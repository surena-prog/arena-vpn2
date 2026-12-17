package com.arena.vpn.core

import com.arena.vpn.model.*
import com.arena.vpn.util.Socks5Auth
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.Base64
import java.util.UUID

object AetherCommandBuilder {

    /**
     * The route-sniff window the profile editor shows by default (`ArenaProfile.routeSniffMs`).
     * A profile that still carries this value is not forwarded as `--route-sniff-ms`, so the core's
     * own default (400 ms) and the JNI HD-boost window (120 ms) keep applying unchanged.
     * Keep these two in step with `ArenaProfile.routeSniffMs`.
     */
    private const val DEFAULT_ROUTE_SNIFF_MS = 150
    private const val MIN_ROUTE_SNIFF_MS = 50
    private const val MAX_ROUTE_SNIFF_MS = 2_000

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    data class BuiltTunnelPlan(
        val cliArgs: List<String>,
        val argsJson: String,
        val primarySocksListen: String,
        val httpProxyListen: String,
        /** The actual SOCKS5 port on 127.0.0.1 that exits from the outermost chain (WARP / Tor / Psiphon) */
        val tunTargetSocksPort: Int,
        val exitIsTcpOnlyOverlay: Boolean,
        /** Protocol-aligned TUN MTU avoiding silent inner-tunnel truncation on 2-hop chains */
        val effectiveTunMtu: Int = 1280
    )

    /**
     * Aligns Android `tun0` and `hev-socks5-tunnel` MTU with Aether's actual inner tunnel budget:
     * - Two-hop tunnels (`GOOL`, `GOOL_CLASSIC` = 1200, `MASQUE_IN_MASQUE` = 1162..1182): clamp to 1160 on IPv4
     *   so full-sized video segments never fragment or silently drop inside the 2nd hop.
     * - Single-hop `MASQUE_H3` / `WIREGUARD` (`TUNNEL_MTU = 1280`): clamp to 1280.
     * - Single-hop `MASQUE_H2` (`H2_TUNNEL_MTU = 1500` outer caps at 1360 SNS-aligned to avoid PPPoE fragmentation on CPE).
     */
    fun computeEffectiveTunMtu(profile: ArenaProfile, settings: GlobalSettings): Int {
        val minMtu = if (settings.enableIpv6Tun) 1280 else 1120
        val requested = settings.tunMtu.coerceIn(minMtu, 9000)
        if (!settings.optimizeStreamingQuality) return requested

        // revert Instagram افت کیفیت: MASQUE_H3/WireGuard دوباره 1280 (ثابت aether) — 1380 روی QUIC ایران فرگمنت می‌داد
        // Video ABR fix: H2 inner 1500 فرگمنت می‌داد روی CPE ایران → 1360 هماهنگ با SNS (1360) تا اینستا/یوتیوب 360 نره
        val protocolCap = when (profile.protocol) {
            AetherProtocol.GOOL,
            AetherProtocol.GOOL_CLASSIC,
            AetherProtocol.MASQUE_IN_MASQUE -> if (settings.enableIpv6Tun) 1280 else 1160
            AetherProtocol.MASQUE_H3,
            AetherProtocol.WIREGUARD -> 1280
            AetherProtocol.GEPH_ONLY -> 1360
            AetherProtocol.MASQUE_H2,
            AetherProtocol.TOR_ONLY,
            AetherProtocol.PSIPHON_ONLY -> 1360
        }
        return minOf(requested, protocolCap).coerceAtLeast(minMtu)
    }

    /**
     * BUG-2026-142: the DNS servers Android installs on `tun0` when Mapped/FakeDNS is off.
     *
     * The old path was `settings.tunnelDns.split(',', ' ').filter { it.isNotEmpty() }` -- no
     * validation at all, wrapped in `runCatching { builder.addDnsServer(...) }`, so a typo, a
     * hostname, or an IPv6 literal on an IPv4-only tunnel was silently dropped one entry at a
     * time. If every entry was bad the TUN ended up with *zero* DNS servers, and Android then
     * resolves through the physical network's resolver -- a DNS leak, from a configuration
     * mistake, with no log line saying so.
     *
     * Two invariants, both about not making things worse:
     *  - never resolve a hostname here. `InetAddress.getByName("dns.example")` would itself
     *    perform a lookup on the physical interface: the very leak this is guarding against.
     *    Only literal-looking tokens are accepted, and IPv6 is screened character-wise before it
     *    is handed to the parser for exactly that reason.
     *  - never hand Android an IPv6 resolver unless the tunnel has an IPv6 address, because the
     *    query would have no route inside `tun0`.
     *
     * Anything left is deduplicated, and an empty result falls back to public IPv4 resolvers --
     * always better than zero, which silently means "use the carrier's".
     */
    fun resolveTunnelDnsServers(raw: String, enableIpv6: Boolean): List<String> {
        val parsed = raw.split(',', ' ', ';', '\n', '\t', '\r')
            .mapNotNull { normalizeTunnelDnsToken(it) }
            .filter { enableIpv6 || ':' !in it }
            .distinct()
        return parsed.ifEmpty { DEFAULT_TUNNEL_DNS_SERVERS }
    }

    private val DEFAULT_TUNNEL_DNS_SERVERS = listOf("1.1.1.1", "1.0.0.1")
    private val TUNNEL_DNS_IPV4_RE = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$")
    private val TUNNEL_DNS_IPV6_CHARS_RE = Regex("^[0-9A-Fa-f:.]+$")

    private fun normalizeTunnelDnsToken(token: String): String? {
        val clean = token.trim().removePrefix("[").removeSuffix("]")
        if (clean.isEmpty()) return null
        if (TUNNEL_DNS_IPV4_RE.matches(clean)) {
            if (clean.split('.').any { (it.toIntOrNull() ?: -1) !in 0..255 }) return null
            val addr = runCatching { InetAddress.getByName(clean) }.getOrNull() ?: return null
            return if (isUsableTunnelDnsAddress(addr)) clean else null
        }
        // Only literal-looking IPv6 reaches InetAddress; letters outside hex/colon/dot are
        // rejected first so a domain name can never trigger a resolver lookup.
        if (':' in clean && TUNNEL_DNS_IPV6_CHARS_RE.matches(clean)) {
            val addr = runCatching { InetAddress.getByName(clean) }.getOrNull() ?: return null
            if (addr !is Inet6Address || !isUsableTunnelDnsAddress(addr)) return null
            // Return the literal the user wrote, not `addr.hostAddress`.
            //
            // `hostAddress` renders the *expanded* form -- `2606:4700:4700::1111` comes back as
            // `2606:4700:4700:0:0:0:0:1111` -- so round-tripping through it silently rewrites
            // the user's configuration. The stored value is only ever handed to `addDnsServer`,
            // which parses it again, so either spelling works; keeping the configured one means
            // the DNS list in settings and the DNS list on `tun0` cannot disagree, and the
            // signature comparison used to decide whether to rebuild `tun0` stays stable.
            // A zone id (`fe80::1%wlan0`) can never reach here: link-local addresses are
            // rejected by `isUsableTunnelDnsAddress` above.
            return clean
        }
        return null
    }

    private fun isUsableTunnelDnsAddress(addr: InetAddress): Boolean =
        !addr.isAnyLocalAddress && !addr.isLoopbackAddress &&
            !addr.isLinkLocalAddress && !addr.isMulticastAddress

    /**
     * Applies the user's MTU request to the native VLESS WebSocket carrier without exceeding the
     * safe envelope of its route. IPv6 retains a 1280-byte floor; chained Aether keeps its 1280
     * ceiling, while Direct/Shroudly VLESS may use up to 1380.
     */
    fun computeVlessTunMtu(settings: GlobalSettings, chainedWithAether: Boolean): Int {
        val minimum = if (settings.enableIpv6Tun && !settings.shroudlyIpv4Only) 1280 else 1120
        // FIX: align to SNS 1360 PPPoE ceiling (was 1380 → fragmented on CPE)
        val maximum = if (chainedWithAether) 1280 else 1360
        return settings.tunMtu.coerceIn(minimum, maximum)
    }

    fun hasValidIdentityFile(file: File): Boolean =
        file.exists() && file.isFile && file.length() > 32L

    /**
     * Returns the exact `aether --register <which>` target required when any WARP/MASQUE
     * identity `.toml` needed by [profile] has not been provisioned yet on disk, or `null`
     * when all required identity files already exist (or when [profile] is a standalone
     * overlay / Zero-Trust enrollment profile).
     */
    fun missingIdentityRegisterTarget(profile: ArenaProfile, filesDir: File): String? {
        if (profile.protocol.usesStandaloneOverlay) return null
        if (profile.ztEnabled) return null
        // The core provisions missing identities after bringing up the reverse carrier.
        if (profile.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL ||
            profile.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL) return null

        val idDir = File(filesDir, "identities")
        val wgFile = File(idDir, "aether-wg.toml")
        val wgSecondaryFile = File(idDir, "aether-wg-secondary.toml")
        val masqueFile = File(idDir, "aether-masque.toml")
        val masqueSecondaryFile = File(idDir, "aether-masque-secondary.toml")
        val goolInnerFile = File(idDir, "aether-masque-gool.toml")

        val hasReverseOverlay =
            profile.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL ||
                profile.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL ||
                profile.gephChainMode == GephChainMode.REVERSE_OUTSIDE_TUNNEL
        val useWiwClassic = !hasReverseOverlay && profile.usesWiwClassicEngine()

        return when (profile.protocol) {
            AetherProtocol.WIREGUARD -> {
                if (hasReverseOverlay) {
                    if (hasValidIdentityFile(masqueFile)) null else "masque"
                } else {
                    if (hasValidIdentityFile(wgFile)) null else "wg"
                }
            }
            AetherProtocol.MASQUE_H3,
            AetherProtocol.MASQUE_H2 -> {
                if (hasValidIdentityFile(masqueFile)) null else "masque"
            }
            AetherProtocol.GOOL,
            AetherProtocol.GOOL_CLASSIC -> {
                if (useWiwClassic) {
                    if (hasValidIdentityFile(wgFile) && hasValidIdentityFile(wgSecondaryFile)) {
                        null
                    } else {
                        "gool-classic"
                    }
                } else {
                    if (hasValidIdentityFile(masqueFile) && hasValidIdentityFile(goolInnerFile)) {
                        null
                    } else {
                        "gool"
                    }
                }
            }
            AetherProtocol.MASQUE_IN_MASQUE -> {
                if (hasValidIdentityFile(masqueFile) && hasValidIdentityFile(masqueSecondaryFile)) {
                    null
                } else {
                    "mim"
                }
            }
            AetherProtocol.TOR_ONLY,
            AetherProtocol.PSIPHON_ONLY,
            AetherProtocol.GEPH_ONLY -> null
        }
    }

    /**
     * Clean Cloudflare Anycast WARP registration API edges (`--api-address`) ordered by
     * IPv6/IPv4 preference so direct WARP API enrollment bypasses ISP DNS poisoning (`10.10.34.35`).
     */
    fun fallbackWarpApiEdges(preferIpv6: Boolean): List<String> {
        // The first two per family are the upstream API front addresses; retain the
        // historical registration edges as further alternatives for networks that filter them.
        val v4 = listOf("104.24.4.6:443", "104.18.0.6:443", "162.159.137.105:443", "162.159.138.105:443")
        val v6 = listOf("[2606:4700:7::a29f:8969]:443", "[2606:4700:7::a29f:8a69]:443", "[2606:4700:d0::a29f:c001]:443", "[2606:4700:4700::1111]:443")
        return if (preferIpv6) v6 + v4 else v4 + v6
    }

    /** Explicit API hosts (private/custom front) must not silently move to public edges. */
    fun registrationWarpApiEdges(profile: ArenaProfile, preferIpv6: Boolean): List<String> {
        val custom = profile.apiAddress.trim()
        val customHost = profile.apiHost.trim().trimEnd('.').lowercase()
        if (customHost.isNotEmpty() &&
            customHost !in setOf("api.devices.cloudflare.com", "api.cloudflareclient.com")) {
            return listOf(custom.ifEmpty { customHost })
        }
        val fallback = fallbackWarpApiEdges(preferIpv6)
        val crossFamily = fallback.firstOrNull { if (preferIpv6) !it.startsWith("[") else it.startsWith("[") }
        val preferred = fallback.filter { if (preferIpv6) it.startsWith("[") else !it.startsWith("[") }
        val ordered = (listOf(custom).filter { it.isNotEmpty() } + preferred.take(2) + listOfNotNull(crossFamily) + preferred.drop(2)).distinct()
        return ordered.take(4)
    }

    /** The literal registration edge must really be direct; a failed profile upstream is not inherited. */
    fun directRegistrationProfile(profile: ArenaProfile): ArenaProfile = profile.copy(upstreamProxy = "")

    /**
     * Builds the deterministic CLI argv for `aether --register <which>` (used both by the
     * automatic fresh-install Anti-DPI bootstrapper on restricted mobile carriers like MCI
     * and by manual identity registration).
     */
    fun buildIdentityRegisterArgs(
        which: String,
        filesDir: File,
        profile: ArenaProfile? = null,
        upstreamSocksUrl: String = "",
        apiAddressOverride: String = "",
        fragmentSize: String = "12-28",
        fragmentDelay: String = "2-6"
    ): List<String> {
        val idDir = File(filesDir, "identities").apply { mkdirs() }
        val effectiveUpstream = upstreamSocksUrl.trim().ifEmpty {
            if (apiAddressOverride.isNotBlank()) "" else profile?.upstreamProxy?.trim().orEmpty()
        }
        val effectiveApiAddr = apiAddressOverride.trim().ifEmpty { profile?.apiAddress?.trim().orEmpty() }
        return buildList {
            add("--register")
            add(which)
            add("--config")
            add(File(idDir, "aether.toml").absolutePath)
            add("--wg-config")
            add(File(idDir, "aether-wg.toml").absolutePath)
            add("--masque-config")
            add(File(idDir, "aether-masque.toml").absolutePath)
            if (effectiveUpstream.isNotEmpty()) {
                add("--upstream")
                add(effectiveUpstream)
                if (profile?.fragmentEnabled == true) {
                    add("--fragment")
                }
            } else {
                add("--fragment")
                add("--fragment-size")
                add(fragmentSize)
                add("--fragment-delay")
                add(fragmentDelay)
            }
            if (profile?.apiHost?.isNotBlank() == true) {
                add("--api-host")
                add(profile.apiHost.trim())
            }
            if (profile?.apiSni?.isNotBlank() == true) {
                add("--api-sni")
                add(profile.apiSni.trim())
            }
            if (effectiveApiAddr.isNotEmpty()) {
                add("--api-address")
                add(effectiveApiAddr)
            }
        }
    }

    fun build(
        profile: ArenaProfile,
        settings: GlobalSettings,
        filesDir: File,
        nativeLibDir: String,
        writeSideEffects: Boolean = true,
        wifiModemGuard: Boolean = false,
        psiphonDnsOverride: String = ""
    ): BuiltTunnelPlan {
        val args = mutableListOf<String>()
        val bindHost = if (settings.allowLanShare) "0.0.0.0" else "127.0.0.1"
        val primarySocks = "$bindHost:${settings.socksPort}"

        args.add("--bind")
        args.add(primarySocks)

        val httpListen = if (settings.httpProxyEnabled) {
            val addr = "$bindHost:${settings.httpProxyPort}"
            args.add("--http-proxy")
            args.add(addr)
            addr
        } else {
            ""
        }

        // Enable real-time byte & uptime atomic counters in aether::stats
        args.add("--stats")
        args.add("--stats-secs")
        args.add("3")
        if (wifiModemGuard) {
            args.add("--router-safe")
        }

        val idDir = File(filesDir, "identities").apply { if (writeSideEffects) mkdirs() }
        val baseConfigFile = File(idDir, "aether.toml")
        val wgConfigFile = File(idDir, "aether-wg.toml")
        val masqueConfigFile = File(idDir, "aether-masque.toml")

        args.add("--config")
        args.add(baseConfigFile.absolutePath)
        args.add("--wg-config")
        args.add(wgConfigFile.absolutePath)
        args.add("--masque-config")
        args.add(masqueConfigFile.absolutePath)

        val hasReverseOverlay = !profile.protocol.usesStandaloneOverlay && (
            profile.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL ||
                profile.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL ||
                profile.gephChainMode == GephChainMode.REVERSE_OUTSIDE_TUNNEL
            )

        val useWiwClassic = profile.usesWiwClassicEngine()

        // Set in every branch that actually selects HTTP/3: `--handshake-via` hands an HTTP/3
        // connection over, so it is emitted only when this command really runs h3 (v2.5.0).
        var h3Selected = false

        // Protocol & Carrier selection
        when (profile.protocol) {
            AetherProtocol.MASQUE_H3 -> {
                args.add("--masque")
                if (hasReverseOverlay) {
                    // Reverse Tor/Psiphon carries TCP only, so MASQUE must run over HTTP/2
                    args.add("--h2")
                } else {
                    args.add("--h3")
                    h3Selected = true
                    if (!profile.quicV2Opener) args.add("--no-quic-v2")
                }
            }

            AetherProtocol.MASQUE_H2 -> {
                args.add("--masque")
                args.add("--h2")
            }

            AetherProtocol.WIREGUARD -> {
                if (hasReverseOverlay) {
                    // Aether refuses --wg over reverse TCP overlays; upgrade cleanly to MASQUE H2
                    args.add("--masque")
                    args.add("--h2")
                } else {
                    args.add("--wg")
                }
            }

            AetherProtocol.GOOL,
            AetherProtocol.GOOL_CLASSIC -> {
                if (hasReverseOverlay) {
                    args.add("--gool")
                    args.add("--h2")
                    val inner = profile.resolvedInnerHop()
                    if (inner.isNotEmpty()) {
                        args.add("--gool-peer")
                        args.add(inner)
                    }
                } else if (useWiwClassic) {
                    args.add("--gool-classic")
                    val outer = profile.resolvedOuterHop()
                    val inner = profile.resolvedInnerHop()
                    if (outer.isNotEmpty()) {
                        args.add("--wiw-outer")
                        args.add(outer)
                    }
                    if (inner.isNotEmpty()) {
                        args.add("--wiw-inner")
                        args.add(inner)
                    }
                    if (outer.isEmpty() && inner.isEmpty()) {
                        args.add("--wiw-scan")
                    }
                } else {
                    args.add("--gool")
                    if (profile.masqueUseH2ForMultiHop) {
                        args.add("--h2")
                    } else {
                        args.add("--h3")
                        h3Selected = true
                        if (!profile.quicV2Opener) args.add("--no-quic-v2")
                    }
                    val inner = profile.resolvedInnerHop()
                    if (inner.isNotEmpty()) {
                        args.add("--gool-peer")
                        args.add(inner)
                    }
                }
            }

            AetherProtocol.MASQUE_IN_MASQUE -> {
                args.add("--mim")
                if (profile.masqueUseH2ForMultiHop || hasReverseOverlay) {
                    args.add("--h2")
                } else {
                    args.add("--h3")
                    h3Selected = true
                    if (!profile.quicV2Opener) args.add("--no-quic-v2")
                }
                val outer = profile.resolvedOuterHop()
                val inner = profile.resolvedInnerHop()
                if (outer.isNotEmpty()) {
                    args.add("--mim-outer")
                    args.add(outer)
                }
                if (inner.isNotEmpty()) {
                    args.add("--mim-inner")
                    args.add(inner)
                }
                if (outer.isEmpty() && inner.isEmpty()) {
                    args.add("--mim-scan")
                }
            }

            AetherProtocol.TOR_ONLY -> {
                args.add("--tor-only")
            }

            AetherProtocol.PSIPHON_ONLY -> {
                args.add("--psiphon-only")
            }

            AetherProtocol.GEPH_ONLY -> {
                args.add("--geph-only")
            }
        }

        // v2.5.0 `--handshake-via <CC|url>`: hand the HTTP/3 handshake to a helper abroad
        // (psiphon in a two-letter region, or a socks5:// / http:// proxy URL) and migrate the
        // connection over afterwards. Emitted only when this command really selected h3 — the
        // upstream rejects it on --h2 / -6, and a reverse overlay forces h2 above.
        profile.h3HandshakeVia.trim().takeIf { h3Selected && it.isNotEmpty() }?.let { via ->
            args.add("--handshake-via")
            args.add(via)
        }

        // Discovery, IP stack, Obfuscation & Smart Gateway Persistence / Rescan Fallback
        if (!profile.protocol.usesStandaloneOverlay) {
            args.add("--scan")
            args.add(profile.scanMode.flagValue)
            val resolvedIpFlag = when (profile.ipStack) {
                IpStackMode.AUTO -> when {
                    settings.globalIpFamilyPolicy == GlobalIpFamilyPolicy.IPV4_STRICT -> "-4"
                    settings.globalIpFamilyPolicy == GlobalIpFamilyPolicy.IPV6_PREFER && !settings.shroudlyIpv4Only -> "-6"
                    settings.enableIpv6Tun && !settings.shroudlyIpv4Only && settings.vlessPreferIpv6 -> "-6"
                    settings.enableIpv6Tun || settings.vlessPreferIpv6 -> "--dual"
                    else -> "-4"
                }
                else -> profile.ipStack.cliFlag
            }
            args.add(resolvedIpFlag)

            val usesDedicatedTwoHopFlags = !hasReverseOverlay && (
                useWiwClassic || profile.protocol == AetherProtocol.MASQUE_IN_MASQUE
                )
            val supportsLastConnRescan = !usesDedicatedTwoHopFlags && profile.protocol in setOf(
                AetherProtocol.MASQUE_H3,
                AetherProtocol.MASQUE_H2,
                AetherProtocol.WIREGUARD,
                AetherProtocol.GOOL
            )
            val savedGateway = profile.resolvedOuterHop()

            if (usesDedicatedTwoHopFlags) {
                args.add(if (profile.quickReconnect) "--quick-reconnect" else "--no-quick-reconnect")
            } else if (supportsLastConnRescan && !profile.lockPeerNoRescan) {
                if (writeSideEffects) {
                    syncProfileLastConnCache(
                        profile = profile,
                        hasReverseOverlay = hasReverseOverlay,
                        idDir = idDir,
                        savedGateway = savedGateway
                    )
                }
                // If this profile has a saved/imported gateway, verify it immediately first
                // via lastconn and automatically fall back to --scan if unreachable!
                val useQuickReconnect = if (savedGateway.isNotEmpty()) true else profile.quickReconnect
                args.add(if (useQuickReconnect) "--quick-reconnect" else "--no-quick-reconnect")
            } else {
                args.add(if (profile.quickReconnect) "--quick-reconnect" else "--no-quick-reconnect")
                if (savedGateway.isNotEmpty()) {
                    args.add("--peer")
                    args.add(savedGateway)
                }
            }

            profile.noizeProfile.cliValue?.let { noize ->
                args.add("--noize")
                args.add(noize)
            }

            // An H2 gateway is a saved candidate unless the user locks it. Passing it as a
            // global --h2-peer override would force every freshly scanned candidate back onto
            // that same dead endpoint. The profile lastconn entry still tries it first.
            if (profile.h2Peer.isNotBlank() &&
                (profile.lockPeerNoRescan || profile.protocol != AetherProtocol.MASQUE_H2 ||
                    profile.customPeer.isNotBlank() && profile.customPeer.trim() != profile.h2Peer.trim())) {
                args.add("--h2-peer")
                args.add(profile.h2Peer.trim())
            }
            if (profile.wgPeer.isNotBlank()) {
                args.add("--wg-peer")
                args.add(profile.wgPeer.trim())
            }

            if (profile.skipDataCheck) {
                args.add("--no-data-check")
            }
            args.add("--startup-secs")
            args.add(profile.startupSecs.coerceIn(5, 180).toString())
            args.add("--validate-secs")
            args.add(profile.validateSecs.coerceIn(3, 60).toString())
            args.add("--reconnect-secs")
            args.add(profile.reconnectSecs.coerceIn(1, 60).toString())
            args.add("--keepalive")
            args.add(profile.wgKeepaliveSecs.coerceIn(3, 120).toString())
            if (profile.noProfileRetry) {
                args.add("--no-profile-retry")
            }
        }

        if (settings.tunnelDns.isNotBlank()) {
            args.add("--dns")
            args.add(settings.tunnelDns.trim())
        }

        // ClientHello Fragmentation:
        // Automatically fragment TLS ClientHello when running direct HTTP/2 MASQUE (so H2 edge scans
        // aren't dropped by SNI DPI) OR when provisioning missing WARP/MASQUE identities directly.
        // When `useShroudlyFrontEnd` is active, `shroudly-core` is already the outbound C11 anti-DPI
        // engine, so avoid adding artificial 2-8ms loopback sleeps ahead of `shroudly-core` unless
        // the user explicitly enabled `profile.fragmentEnabled`.
        val usesH2Carrier = !profile.useShroudlyFrontEnd &&
            !profile.protocol.usesStandaloneOverlay && !hasReverseOverlay && (
                profile.protocol == AetherProtocol.MASQUE_H2 ||
                    (profile.masqueUseH2ForMultiHop &&
                        profile.protocol in setOf(AetherProtocol.GOOL, AetherProtocol.MASQUE_IN_MASQUE))
                )
        val needsIdentityEnrollment = !profile.useShroudlyFrontEnd &&
            writeSideEffects &&
            !profile.protocol.usesStandaloneOverlay &&
            (!hasValidIdentityFile(wgConfigFile) ||
                !hasValidIdentityFile(masqueConfigFile) ||
                missingIdentityRegisterTarget(profile, filesDir) != null)

        if (profile.fragmentEnabled || usesH2Carrier || needsIdentityEnrollment) {
            args.add("--fragment")
            val enrollmentOnly = needsIdentityEnrollment && !profile.fragmentEnabled && !usesH2Carrier
            // CPE_GUARD fix: on Home Wi-Fi use gentler fragmentation to reduce ABR downgrade (less overhead, fewer small packets)
            val defaultSize = if (enrollmentOnly) "24-48" else if (wifiModemGuard) "14-28" else "8-16"
            val defaultDelay = if (enrollmentOnly) "2-6" else if (wifiModemGuard) "1-4" else "2-8"
            val fSize = profile.fragmentSize.trim().ifEmpty { defaultSize }
            val fDelay = profile.fragmentDelay.trim().ifEmpty { defaultDelay }
            args.add("--fragment-size")
            args.add(fSize)
            args.add("--fragment-delay")
            args.add(fDelay)
        }

        // TLS Fingerprint & ECH Lab
        if (profile.masqueSni.isNotBlank()) {
            args.add("--masque-sni")
            args.add(profile.masqueSni.trim())
        }
        if (profile.tlsVerify) {
            args.add("--tls-verify")
        }
        when (profile.echMode) {
            EchMode.OFF -> Unit
            EchMode.AUTO -> {
                args.add("--ech")
                args.add("auto")
                if (profile.echDns.isNotBlank()) {
                    args.add("--ech-dns")
                    args.add(profile.echDns.trim())
                }
                if (profile.echDomain.isNotBlank()) {
                    args.add("--ech-domain")
                    args.add(profile.echDomain.trim())
                }
            }
            EchMode.CUSTOM_BASE64 -> {
                if (profile.echCustomBase64.isNotBlank()) {
                    args.add("--ech")
                    args.add(profile.echCustomBase64.trim())
                }
            }
        }

        when (profile.tlsPreset) {
            TlsFingerprintPreset.CHROME_DEFAULT -> Unit
            TlsFingerprintPreset.FIREFOX_LIKE -> {
                args.add("--tls-groups")
                args.add("X25519:P-256:P-384")
                args.add("--tls-cert-compression")
                args.add("zlib:brotli:zstd")
                args.add("--disable-extension-permutation")
                if (profile.echMode == EchMode.OFF) {
                    args.add("--enable-ech-grease")
                }
            }
            TlsFingerprintPreset.POST_QUANTUM -> {
                args.add("--tls-groups")
                args.add("X25519MLKEM768:X25519:P-256:P-384")
                args.add("--tls-key-shares")
                args.add("X25519MLKEM768:X25519")
                args.add("--tls-cert-compression")
                args.add("brotli")
                args.add("--tls-alps")
                args.add("new")
                args.add("--enable-grease-sigalgs")
                if (profile.echMode == EchMode.OFF) {
                    args.add("--enable-ech-grease")
                }
            }
            TlsFingerprintPreset.CUSTOM -> {
                if (profile.tls13Ciphers.isNotBlank()) {
                    args.add("--tls13-ciphers")
                    args.add(profile.tls13Ciphers.trim())
                }
                if (profile.tls12Ciphers.isNotBlank()) {
                    args.add("--tls-ciphers")
                    args.add(profile.tls12Ciphers.trim())
                }
                if (profile.tlsGroups.isNotBlank()) {
                    args.add("--tls-groups")
                    args.add(profile.tlsGroups.trim())
                }
                if (profile.tlsKeyShares.isNotBlank()) {
                    args.add("--tls-key-shares")
                    args.add(profile.tlsKeyShares.trim())
                }
                if (profile.tlsSigAlgs.isNotBlank()) {
                    args.add("--tls-sigalgs")
                    args.add(profile.tlsSigAlgs.trim())
                }
                if (profile.tlsCertCompression.isNotBlank()) {
                    args.add("--tls-cert-compression")
                    args.add(profile.tlsCertCompression.trim())
                }
                if (profile.tlsAlps in setOf("new", "old")) {
                    args.add("--tls-alps")
                    args.add(profile.tlsAlps)
                }
                if (profile.tlsTrustAnchors.isNotBlank()) {
                    args.add("--tls-trust-anchors")
                    args.add(profile.tlsTrustAnchors.trim())
                }
                if (profile.tlsServerPadding.isNotBlank()) {
                    args.add("--tls-server-padding")
                    args.add(profile.tlsServerPadding.trim())
                }
                if (profile.disableGrease) args.add("--disable-grease")
                if (profile.enableGreaseSigAlgs) args.add("--enable-grease-sigalgs")
                if (profile.enableEchGrease && profile.echMode == EchMode.OFF) {
                    args.add("--enable-ech-grease")
                }
                if (profile.disableOcspStapling) args.add("--disable-ocsp-stapling")
                if (profile.disableSct) args.add("--disable-sct")
                if (profile.disableSessionTicket) args.add("--disable-session-ticket")
                if (profile.disableExtensionPermutation) args.add("--disable-extension-permutation")
            }
        }

        // Tor Overlay / Standalone configuration
        val torActive = profile.protocol == AetherProtocol.TOR_ONLY ||
            (!profile.protocol.usesStandaloneOverlay && profile.torChainMode != TorChainMode.OFF)

        if (torActive) {
            if (profile.protocol != AetherProtocol.TOR_ONLY) {
                when (profile.torChainMode) {
                    TorChainMode.CHAIN_INSIDE_TUNNEL -> args.add("--tor")
                    TorChainMode.REVERSE_OUTSIDE_TUNNEL -> args.add("--tor-reverse")
                    TorChainMode.OFF -> Unit
                }
                args.add("--tor-bind")
                args.add("$bindHost:${settings.torBindPort}")
            }

            val torDir = File(filesDir, "tor-state").apply { if (writeSideEffects) mkdirs() }
            args.add("--tor-dir")
            args.add(torDir.absolutePath)

            val lyrebird = File(nativeLibDir, "liblyrebird.so")
            if (lyrebird.exists()) {
                for (pt in listOf("obfs4", "webtunnel", "snowflake", "meek_lite", "obfs3", "scramblesuit")) {
                    args.add("--tor-pt")
                    args.add("$pt=${lyrebird.absolutePath}")
                }
            }

            when (profile.torBridgeMode) {
                TorBridgeMode.AUTO -> Unit
                TorBridgeMode.FORCED_BRIDGES -> args.add("--tor-bridges")
                TorBridgeMode.DISABLED -> args.add("--no-tor-bridges")
                TorBridgeMode.MANUAL -> {
                    profile.torManualBridges.lineSequence()
                        .map { it.trim() }
                        .filter { it.isNotEmpty() && !it.startsWith("#") }
                        .forEach { bridgeLine ->
                            args.add("--tor-bridge")
                            args.add(bridgeLine)
                        }
                }
            }

            if (profile.torRelays.isNotBlank()) {
                args.add("--tor-relays")
                args.add(profile.torRelays.trim())
            }
            if (profile.torRelayPorts.isNotBlank()) {
                args.add("--tor-relay-ports")
                args.add(profile.torRelayPorts.trim())
            }
            // Bridgedb country hint (`AETHER_TOR_COUNTRY`); the editor field existed but was
            // never forwarded, so a country the user typed changed nothing about bridge choice.
            if (profile.torCountry.isNotBlank()) {
                args.add("--tor-country")
                args.add(profile.torCountry.trim().uppercase())
            }
        }

        // Psiphon Overlay / Standalone configuration
        val psiphonActive = profile.protocol == AetherProtocol.PSIPHON_ONLY ||
            (!profile.protocol.usesStandaloneOverlay &&
                profile.psiphonChainMode != PsiphonChainMode.OFF &&
                !(profile.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL &&
                    profile.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL))

        if (psiphonActive) {
            if (profile.protocol != AetherProtocol.PSIPHON_ONLY) {
                when (profile.psiphonChainMode) {
                    PsiphonChainMode.CHAIN_INSIDE_TUNNEL -> args.add("--psiphon")
                    PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL -> args.add("--psiphon-reverse")
                    PsiphonChainMode.OFF -> Unit
                }
                args.add("--psiphon-bind")
                args.add("$bindHost:${settings.psiphonBindPort}")
            }

            val psiphonDir = File(filesDir, "psiphon-state").apply { if (writeSideEffects) mkdirs() }
            args.add("--psiphon-dir")
            args.add(psiphonDir.absolutePath)

            val psiphonBin = File(nativeLibDir, "libpsiphon.so")
            if (psiphonBin.exists()) {
                args.add("--psiphon-bin")
                args.add(psiphonBin.absolutePath)
            }

            if (profile.psiphonFrontingMode.isNotBlank()) {
                args.add("--psiphon-mode")
                args.add(profile.psiphonFrontingMode.trim())
            }
            if (profile.psiphonRegion.length == 2) {
                args.add("--psiphon-region")
                args.add(profile.psiphonRegion.trim().uppercase())
            }
            if (profile.psiphonCdnSets.isNotBlank()) {
                args.add("--psiphon-cdn-sets")
                args.add(profile.psiphonCdnSets.trim())
            }
            if (profile.psiphonCdnIps.isNotBlank()) {
                args.add("--psiphon-cdn-ips")
                args.add(profile.psiphonCdnIps.trim())
            }
            if (profile.psiphonCdnSni.isNotBlank()) {
                args.add("--psiphon-cdn-sni")
                args.add(profile.psiphonCdnSni.trim())
            }
            if (psiphonDnsOverride.isNotBlank()) {
                args.add("--psiphon-dns")
                args.add(psiphonDnsOverride.trim())
            }
        }

        // Exit Country Filter
        if (profile.exitLocSpec.isNotBlank()) {
            args.add("--exit-loc")
            args.add(profile.exitLocSpec.trim())
            args.add("--exit-loc-secs")
            args.add(profile.exitLocSecs.coerceIn(15, 3600).toString())
        }

        // Domain / IP / Port Routing
        val directEntries = buildList {
            if (profile.routeDirect.isNotBlank()) add(profile.routeDirect.trim())
            if (profile.domesticIrDirect) {
                add("ir,aparat.com,digikala.com,snapp.ir,divar.ir,torob.com,shaparak.ir")
            }
        }.joinToString(",")
        if (directEntries.isNotBlank()) {
            args.add("--route-direct")
            args.add(directEntries)
        }

        val blockEntries = buildList {
            if (profile.routeBlock.isNotBlank()) add(profile.routeBlock.trim())
            if (profile.blockAdsAndTrackers) {
                add("doubleclick.net,googlesyndication.com,googleadservices.com,app-measurement.com,port:25")
            }
        }.joinToString(",")
        if (blockEntries.isNotBlank()) {
            args.add("--route-block")
            args.add(blockEntries)
        }

        // Route sniffing: the editor has always shown `--route-sniff` / `--route-sniff-ms`, and the
        // fields were saved with the profile, but nothing ever put them on the command line — so
        // both controls were inert (and typing either one into a CLI line reached the core as an
        // unknown option, which refuses to start a session at all; `core/aether/src/cli.rs` now
        // parses both). Only a *customised* window is forwarded: the editor default of 150 ms is
        // left alone so the JNI HD-boost window (120 ms) and the core default (400 ms) still apply.
        if (!profile.routeSniff) {
            args.add("--no-route-sniff")
        } else if (profile.routeSniffMs != DEFAULT_ROUTE_SNIFF_MS) {
            args.add("--route-sniff-ms")
            args.add(profile.routeSniffMs.coerceIn(MIN_ROUTE_SNIFF_MS, MAX_ROUTE_SNIFF_MS).toString())
        }
        if (!profile.autoReprovision) {
            args.add("--no-reprovision")
        }

        // Upstream Proxy
        if (profile.upstreamProxy.isNotBlank()) {
            args.add("--upstream")
            args.add(profile.upstreamProxy.trim())
        }

        // WARP API overrides
        if (profile.apiHost.isNotBlank()) {
            args.add("--api-host")
            args.add(profile.apiHost.trim())
        }
        if (profile.apiSni.isNotBlank()) {
            args.add("--api-sni")
            args.add(profile.apiSni.trim())
        }
        if (profile.apiAddress.isNotBlank()) {
            args.add("--api-address")
            args.add(profile.apiAddress.trim())
        }

        // Zero Trust Organization Enrollment
        if (profile.ztEnabled && profile.ztTeamName.isNotBlank()) {
            args.add("--team")
            args.add(profile.ztTeamName.trim())
            when (profile.ztAuthMode) {
                ZeroTrustAuthMode.SERVICE_TOKEN -> {
                    if (profile.ztClientId.isNotBlank() && profile.ztClientSecret.isNotBlank()) {
                        args.add("--access-id")
                        args.add(profile.ztClientId.trim())
                        args.add("--access-secret")
                        args.add(profile.ztClientSecret.trim())
                    }
                }
                ZeroTrustAuthMode.TOKEN -> {
                    if (profile.ztAccessToken.isNotBlank()) {
                        args.add("--access-token")
                        args.add(profile.ztAccessToken.trim())
                    }
                }
            }
            if (profile.ztGateway) {
                args.add("--gateway")
            }
        }

        // Extra user-specified CLI flags preserved from direct CLI creation
        if (profile.extraCliFlags.isNotBlank()) {
            args.addAll(tokenizeShellArgs(profile.extraCliFlags))
        }

        // Performance & Log Verbosity (auto-upgrade to high buffer pool on 6+ core mobile SoCs)
        val effectivePerf = when {
            settings.perfProfile in setOf("low", "medium", "high") -> settings.perfProfile
            Runtime.getRuntime().availableProcessors() >= 6 -> "high"
            else -> ""
        }
        if (effectivePerf.isNotEmpty()) {
            args.add("--perf")
            args.add(effectivePerf)
        }
        args.add("--log-level")
        args.add(settings.logLevel)

        // Determine which local SOCKS5 port represents the true exit of the configured stack
        val tunTargetPort = when {
            profile.protocol == AetherProtocol.TOR_ONLY -> settings.socksPort
            profile.protocol == AetherProtocol.PSIPHON_ONLY -> settings.socksPort
            profile.protocol == AetherProtocol.GEPH_ONLY -> settings.socksPort
            profile.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL -> settings.gephBindPort
            profile.torChainMode == TorChainMode.CHAIN_INSIDE_TUNNEL -> settings.torBindPort
            profile.psiphonChainMode == PsiphonChainMode.CHAIN_INSIDE_TUNNEL -> settings.psiphonBindPort
            else -> settings.socksPort
        }

        val tcpOnlyExit = profile.protocol == AetherProtocol.TOR_ONLY ||
            profile.protocol == AetherProtocol.PSIPHON_ONLY ||
            profile.torChainMode == TorChainMode.CHAIN_INSIDE_TUNNEL ||
            profile.psiphonChainMode == PsiphonChainMode.CHAIN_INSIDE_TUNNEL

        val effectiveMtu = computeEffectiveTunMtu(profile, settings)
        val nativeArgs = if (settings.optimizeStreamingQuality) {
            args + "--arena-hd-stream"
        } else {
            args
        }

        return BuiltTunnelPlan(
            cliArgs = args,
            argsJson = json.encodeToString(nativeArgs),
            primarySocksListen = primarySocks,
            httpProxyListen = httpListen,
            tunTargetSocksPort = tunTargetPort,
            exitIsTcpOnlyOverlay = tcpOnlyExit,
            effectiveTunMtu = effectiveMtu
        )
    }

    /**
     * Synchronizes Aether's `<config>-lastconn.toml` file with the profile's saved gateway.
     *
     * Why this beats `--peer` when [ArenaProfile.lockPeerNoRescan] is false:
     * In `core/aether`, `--peer` forces a single static IP forever without fallback, whereas
     * `lastconn` + `--quick-reconnect` verifies the profile's saved gateway first (~1s) and
     * automatically falls back to `--scan <mode>` when that gateway becomes unreachable!
     */
    private fun syncProfileLastConnCache(
        profile: ArenaProfile,
        hasReverseOverlay: Boolean,
        idDir: File,
        savedGateway: String
    ) {
        val effectiveWg = profile.protocol == AetherProtocol.WIREGUARD && !hasReverseOverlay
        val lastConnFile = if (effectiveWg) {
            File(idDir, "aether-wg-lastconn.toml")
        } else {
            File(idDir, "aether-masque-lastconn.toml")
        }

        if (savedGateway.isBlank()) {
            // Ensure a profile with no saved gateway performs its own clean scan first
            runCatching { if (lastConnFile.exists()) lastConnFile.delete() }
            return
        }

        val carrier = when {
            effectiveWg -> "wireguard"
            profile.protocol == AetherProtocol.MASQUE_H2 ||
                profile.masqueUseH2ForMultiHop ||
                hasReverseOverlay -> "masque-h2"
            else -> "masque-h3"
        }
        val noizeName = profile.noizeProfile.cliValue ?: "firewall"
        val escapedPeer = savedGateway.replace("\"", "")
        val tomlContent = buildString {
            appendLine("peer = \"$escapedPeer\"")
            appendLine("profile = \"$noizeName\"")
            appendLine("carrier = \"$carrier\"")
            appendLine("recent = [\"$escapedPeer\"]")
        }
        runCatching { lastConnFile.writeText(tomlContent) }
    }

    /**
     * Generates the YAML configuration consumed by libhev-socks5-tunnel.so (v2.19.3).
     */
    fun buildHevSocks5TunnelYaml(
        socksPort: Int,
        mtu: Int,
        enableIpv6: Boolean,
        enableMapDns: Boolean,
        tcpOnlyOverlay: Boolean,
        socksAuth: Socks5Auth? = null,
        udpRecvBufferSize: Int = 2_097_152,
        udpReadWriteTimeoutMs: Int = 60_000
    ): String {
        val udpMode = if (tcpOnlyOverlay) "tcp" else "udp"
        val useMapDns = enableMapDns || tcpOnlyOverlay
        return buildString {
            appendLine("tunnel:")
            appendLine("  name: tun0")
            appendLine("  mtu: ${mtu.coerceIn(1120, 9000)}")
            appendLine("  multi-queue: false")
            appendLine("  ipv4: 198.18.0.1")
            if (enableIpv6) {
                appendLine("  ipv6: 'fc00::1'")
            }
            appendLine("  icmp: 'reply'")
            appendLine()
            appendLine("socks5:")
            appendLine("  port: $socksPort")
            appendLine("  address: 127.0.0.1")
            appendLine("  udp: '$udpMode'")
            if (socksAuth != null && socksAuth.user.isNotBlank()) {
                appendLine("  username: '${socksAuth.user}'")
                appendLine("  password: '${socksAuth.pass}'")
            }
            if (useMapDns) {
                appendLine()
                appendLine("mapdns:")
                appendLine("  address: 198.18.0.2")
                appendLine("  port: 53")
                // RFC 2544 isolated benchmark subnet (`BUG-2026-029`): avoids colliding with
                // ISP WAN CGNAT (`100.64.0.0/10`) on home Wi-Fi modems during TUN teardown!
                appendLine("  network: 198.19.0.0")
                appendLine("  netmask: 255.255.0.0")
                appendLine("  cache-size: 10000")
            }
            appendLine()
            appendLine("misc:")
            appendLine("  task-stack-size: 86016")
            appendLine("  tcp-buffer-size: 262144")
            appendLine("  udp-recv-buffer-size: ${udpRecvBufferSize.coerceIn(65_536, 8_388_608)}")
            appendLine("  connect-timeout: 8000")
            appendLine("  tcp-read-write-timeout: 300000")
            appendLine("  udp-read-write-timeout: ${udpReadWriteTimeoutMs.coerceIn(5_000, 300_000)}")
            appendLine("  log-level: warn")
        }
    }

    /**
     * Exports a portable, human-readable `aether` CLI command representing [profile].
     * Examples:
     * - `aether --protocol wg --scan balanced --ip v4 --peer 162.159.195.11:946 --quick-reconnect`
     * - `aether --protocol gool --scan balanced --ip v4 --wiw-outer 188.114.98.137:890 --wiw-inner 162.159.192.149:859 --quick-reconnect`
     */
    fun exportPortableCliCommand(profile: ArenaProfile): String {
        val parts = mutableListOf("aether")
        val useWiwClassic = profile.usesWiwClassicEngine()
        val outerHop = profile.resolvedOuterHop()
        val innerHop = profile.resolvedInnerHop()

        when (profile.protocol) {
            AetherProtocol.WIREGUARD -> {
                parts.add("--protocol"); parts.add("wg")
            }
            AetherProtocol.MASQUE_H3 -> {
                parts.add("--protocol"); parts.add("masque"); parts.add("--h3")
                if (!profile.quicV2Opener) parts.add("--no-quic-v2")
            }
            AetherProtocol.MASQUE_H2 -> {
                parts.add("--protocol"); parts.add("masque"); parts.add("--h2")
            }
            AetherProtocol.GOOL,
            AetherProtocol.GOOL_CLASSIC -> {
                parts.add("--protocol"); parts.add("gool")
                if (useWiwClassic) {
                    if (outerHop.isEmpty() && innerHop.isEmpty()) {
                        parts.add("--gool-classic")
                    }
                } else if (profile.masqueUseH2ForMultiHop) {
                    parts.add("--h2")
                } else if (!profile.quicV2Opener) {
                    parts.add("--no-quic-v2")
                }
            }
            AetherProtocol.MASQUE_IN_MASQUE -> {
                parts.add("--protocol"); parts.add("mim")
                if (profile.masqueUseH2ForMultiHop) parts.add("--h2")
                else if (!profile.quicV2Opener) parts.add("--no-quic-v2")
            }
            AetherProtocol.TOR_ONLY -> parts.add("--tor-only")
            AetherProtocol.PSIPHON_ONLY -> parts.add("--psiphon-only")
            AetherProtocol.GEPH_ONLY -> parts.add("--geph-only")
        }

        if (!profile.protocol.usesStandaloneOverlay) {
            parts.add("--scan")
            parts.add(profile.scanMode.flagValue)
            parts.add("--ip")
            parts.add(
                when (profile.ipStack) {
                    IpStackMode.AUTO -> "auto"
                    IpStackMode.IPV4 -> "v4"
                    IpStackMode.IPV6 -> "v6"
                    IpStackMode.DUAL -> "both"
                }
            )
            when {
                useWiwClassic -> {
                    if (outerHop.isNotEmpty()) {
                        parts.add("--wiw-outer"); parts.add(outerHop)
                    }
                    if (innerHop.isNotEmpty()) {
                        parts.add("--wiw-inner"); parts.add(innerHop)
                    }
                }
                profile.protocol == AetherProtocol.GOOL -> {
                    if (outerHop.isNotEmpty()) {
                        parts.add("--peer"); parts.add(outerHop)
                    }
                    if (innerHop.isNotEmpty()) {
                        parts.add("--gool-peer"); parts.add(innerHop)
                    }
                }
                profile.protocol == AetherProtocol.MASQUE_IN_MASQUE -> {
                    if (outerHop.isNotEmpty()) {
                        parts.add("--mim-outer"); parts.add(outerHop)
                    }
                    if (innerHop.isNotEmpty()) {
                        parts.add("--mim-inner"); parts.add(innerHop)
                    }
                }
                else -> {
                    if (outerHop.isNotEmpty()) {
                        parts.add("--peer"); parts.add(outerHop)
                    }
                }
            }
            if (profile.quickReconnect) {
                parts.add("--quick-reconnect")
            } else {
                parts.add("--no-quick-reconnect")
            }
            profile.noizeProfile.cliValue?.let {
                parts.add("--noize")
                parts.add(it)
            }
        }

        if (profile.fragmentEnabled) {
            parts.add("--fragment")
            if (profile.fragmentSize != "8-16" && profile.fragmentSize.isNotBlank()) {
                parts.add("--fragment-size"); parts.add(profile.fragmentSize.trim())
            }
            if (profile.fragmentDelay != "2-10" && profile.fragmentDelay.isNotBlank()) {
                parts.add("--fragment-delay"); parts.add(profile.fragmentDelay.trim())
            }
        }
        if (profile.masqueSni.isNotBlank()) {
            parts.add("--masque-sni"); parts.add(profile.masqueSni.trim())
        }
        when (profile.echMode) {
            EchMode.OFF -> Unit
            EchMode.AUTO -> { parts.add("--ech"); parts.add("auto") }
            EchMode.CUSTOM_BASE64 -> if (profile.echCustomBase64.isNotBlank()) {
                parts.add("--ech"); parts.add(profile.echCustomBase64.trim())
            }
        }
        if (!profile.protocol.usesStandaloneOverlay) {
            when (profile.gephChainMode) {
                GephChainMode.OFF -> Unit
                GephChainMode.CHAIN_INSIDE_TUNNEL -> parts.add("--geph")
                GephChainMode.REVERSE_OUTSIDE_TUNNEL -> parts.add("--geph-reverse")
            }
        }
        if (profile.protocol == AetherProtocol.GEPH_ONLY || profile.gephChainMode != GephChainMode.OFF) {
            if (profile.gephRegion.isNotBlank()) {
                parts.add("--geph-region"); parts.add(profile.gephRegion.trim().uppercase())
            }
            if (profile.gephDirectExit.isNotBlank()) {
                parts.add("--geph-direct-exit"); parts.add(profile.gephDirectExit.trim())
            }
            if (profile.gephForceTcpBridges) {
                parts.add("--geph-force-tcp")
            }
        }
        if (profile.exitLocSpec.isNotBlank()) {
            parts.add("--exit-loc"); parts.add(profile.exitLocSpec.trim())
        }
        if (profile.extraCliFlags.isNotBlank()) {
            parts.addAll(tokenizeShellArgs(profile.extraCliFlags))
        }
        return parts.joinToString(" ") { arg ->
            if (arg.contains(' ') || arg.contains(';')) "\"$arg\"" else arg
        }
    }

    /**
     * Exports [profile] in the standard human-readable `aether://` share URI format:
     * - Single-hop: `aether://162.159.195.11:946?protocol=wg&scan=balanced&ip=v4#ty`
     * - Two-hop: `aether://?protocol=gool&scan=balanced&ip=v4&outer=188.114.98.137%3A890&inner=162.159.192.149%3A859#Gool%20%28balanced%29`
     *
     * Sensitive Zero Trust secrets (`ztAccessToken`, `ztClientSecret`) are never exported.
     */
    fun exportProfileUri(profile: ArenaProfile): String {
        val isTwoHop = profile.protocol.isTwoHopProtocol
        val useWiwClassic = profile.usesWiwClassicEngine()
        val outerHop = profile.resolvedOuterHop()
        val innerHop = profile.resolvedInnerHop()
        val authority = if (isTwoHop) "" else outerHop.ifBlank { "auto" }
        val params = LinkedHashMap<String, String>()

        params["protocol"] = when (profile.protocol) {
            AetherProtocol.WIREGUARD -> "wg"
            AetherProtocol.MASQUE_H3 -> "masque"
            AetherProtocol.MASQUE_H2 -> "masque-h2"
            AetherProtocol.GOOL, AetherProtocol.GOOL_CLASSIC -> "gool"
            AetherProtocol.MASQUE_IN_MASQUE -> "mim"
            AetherProtocol.TOR_ONLY -> "tor-only"
            AetherProtocol.PSIPHON_ONLY -> "psiphon-only"
            AetherProtocol.GEPH_ONLY -> "geph-only"
        }

        if (!profile.protocol.usesStandaloneOverlay) {
            params["scan"] = profile.scanMode.flagValue
            params["ip"] = when (profile.ipStack) {
                IpStackMode.AUTO -> "auto"
                IpStackMode.IPV4 -> "v4"
                IpStackMode.IPV6 -> "v6"
                IpStackMode.DUAL -> "both"
            }
            if (isTwoHop) {
                if (outerHop.isNotEmpty()) params["outer"] = outerHop
                if (innerHop.isNotEmpty()) params["inner"] = innerHop
                if (useWiwClassic && (outerHop.isEmpty() || !ArenaEndpointUtils.isWireGuardOnlyEndpoint(outerHop))) {
                    params["mode"] = "classic"
                }
            }
            if (!profile.quickReconnect) params["quick_reconnect"] = "0"
            if (profile.lockPeerNoRescan) params["lock_peer"] = "1"
            if (!useWiwClassic &&
                profile.masqueUseH2ForMultiHop &&
                (profile.protocol == AetherProtocol.GOOL || profile.protocol == AetherProtocol.MASQUE_IN_MASQUE)
            ) {
                params["carrier"] = "h2"
            }
            if (!useWiwClassic &&
                profile.protocol.isMasqueBased &&
                profile.protocol != AetherProtocol.MASQUE_H2 &&
                !profile.quicV2Opener
            ) {
                params["quic_v2"] = "0"
            }
            profile.noizeProfile.cliValue?.let { params["noize"] = it }
            if (profile.skipDataCheck) params["no_data_check"] = "1"

            if (profile.h2Peer.isNotBlank() && profile.h2Peer.trim() != outerHop) {
                params["h2_peer"] = profile.h2Peer.trim()
            }
            if (profile.wgPeer.isNotBlank() && profile.wgPeer.trim() != outerHop) {
                params["wg_peer"] = profile.wgPeer.trim()
            }

            if (profile.startupSecs != 30) params["startup_secs"] = profile.startupSecs.toString()
            if (profile.validateSecs != 10) params["validate_secs"] = profile.validateSecs.toString()
            if (profile.reconnectSecs != 2) params["reconnect_secs"] = profile.reconnectSecs.toString()
            if (profile.wgKeepaliveSecs != 15) params["keepalive"] = profile.wgKeepaliveSecs.toString()
            if (profile.noProfileRetry) params["no_profile_retry"] = "1"
        }

        if (profile.fragmentEnabled) {
            params["fragment"] = "1"
            if (profile.fragmentSize.isNotBlank() && profile.fragmentSize != "8-16") {
                params["fragment_size"] = profile.fragmentSize.trim()
            }
            if (profile.fragmentDelay.isNotBlank() && profile.fragmentDelay != "2-10") {
                params["fragment_delay"] = profile.fragmentDelay.trim()
            }
        }

        if (profile.masqueSni.isNotBlank()) params["sni"] = profile.masqueSni.trim()
        if (profile.tlsVerify) params["tls_verify"] = "1"

        when (profile.echMode) {
            EchMode.OFF -> Unit
            EchMode.AUTO -> {
                params["ech"] = "auto"
                if (profile.echDns.isNotBlank()) params["ech_dns"] = profile.echDns.trim()
                if (profile.echDomain.isNotBlank()) params["ech_domain"] = profile.echDomain.trim()
            }
            EchMode.CUSTOM_BASE64 -> {
                if (profile.echCustomBase64.isNotBlank()) params["ech"] = profile.echCustomBase64.trim()
            }
        }

        when (profile.tlsPreset) {
            TlsFingerprintPreset.CHROME_DEFAULT -> Unit
            TlsFingerprintPreset.FIREFOX_LIKE -> params["tls"] = "firefox"
            TlsFingerprintPreset.POST_QUANTUM -> params["tls"] = "pq"
            TlsFingerprintPreset.CUSTOM -> {
                params["tls"] = "custom"
                if (profile.tlsGroups.isNotBlank()) params["tls_groups"] = profile.tlsGroups.trim()
                if (profile.tlsKeyShares.isNotBlank()) params["tls_key_shares"] = profile.tlsKeyShares.trim()
                if (profile.tls13Ciphers.isNotBlank()) params["tls13_ciphers"] = profile.tls13Ciphers.trim()
                if (profile.tls12Ciphers.isNotBlank()) params["tls_ciphers"] = profile.tls12Ciphers.trim()
                if (profile.tlsSigAlgs.isNotBlank()) params["tls_sigalgs"] = profile.tlsSigAlgs.trim()
                if (profile.tlsCertCompression.isNotBlank()) params["tls_cert_comp"] = profile.tlsCertCompression.trim()
                if (profile.tlsAlps.isNotBlank()) params["tls_alps"] = profile.tlsAlps.trim()
            }
        }

        if (!profile.protocol.usesStandaloneOverlay) {
            when (profile.torChainMode) {
                TorChainMode.OFF -> Unit
                TorChainMode.CHAIN_INSIDE_TUNNEL -> params["tor"] = "chain"
                TorChainMode.REVERSE_OUTSIDE_TUNNEL -> params["tor"] = "reverse"
            }
            when (profile.psiphonChainMode) {
                PsiphonChainMode.OFF -> Unit
                PsiphonChainMode.CHAIN_INSIDE_TUNNEL -> params["psiphon"] = "chain"
                PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL -> params["psiphon"] = "reverse"
            }
            when (profile.gephChainMode) {
                GephChainMode.OFF -> Unit
                GephChainMode.CHAIN_INSIDE_TUNNEL -> params["geph"] = "chain"
                GephChainMode.REVERSE_OUTSIDE_TUNNEL -> params["geph"] = "reverse"
            }
        }

        if (profile.protocol == AetherProtocol.TOR_ONLY || profile.torChainMode != TorChainMode.OFF) {
            when (profile.torBridgeMode) {
                TorBridgeMode.AUTO -> Unit
                TorBridgeMode.FORCED_BRIDGES -> params["tor_bridges"] = "forced"
                TorBridgeMode.DISABLED -> params["tor_bridges"] = "off"
                TorBridgeMode.MANUAL -> {
                    params["tor_bridges"] = "manual"
                    if (profile.torManualBridges.isNotBlank()) {
                        params["tor_bridge_lines"] = profile.torManualBridges.trim()
                    }
                }
            }
            if (profile.torRelays.isNotBlank() && profile.torRelays != "auto") {
                params["tor_relays"] = profile.torRelays.trim()
            }
            if (profile.torRelayPorts.isNotBlank() && profile.torRelayPorts != "web") {
                params["tor_ports"] = profile.torRelayPorts.trim()
            }
        }

        if (profile.protocol == AetherProtocol.PSIPHON_ONLY || profile.psiphonChainMode != PsiphonChainMode.OFF) {
            if (profile.psiphonFrontingMode.isNotBlank() && profile.psiphonFrontingMode != "auto") {
                params["psiphon_mode"] = profile.psiphonFrontingMode.trim()
            }
            if (profile.psiphonRegion.isNotBlank()) {
                params["psiphon_region"] = profile.psiphonRegion.trim().uppercase()
            }
            if (profile.psiphonCdnSni.isNotBlank()) params["psiphon_sni"] = profile.psiphonCdnSni.trim()
        }

        // Geph5 non-sensitive topology params (gephPlusSecret is intentionally NEVER exported!)
        if (profile.protocol == AetherProtocol.GEPH_ONLY || profile.gephChainMode != GephChainMode.OFF) {
            if (profile.gephRegion.isNotBlank()) {
                params["geph_region"] = profile.gephRegion.trim().uppercase()
            }
            if (profile.gephDirectExit.isNotBlank()) {
                params["geph_direct"] = profile.gephDirectExit.trim()
            }
            if (profile.gephForceTcpBridges) {
                params["geph_tcp"] = "1"
            }
        }

        if (profile.exitLocSpec.isNotBlank()) {
            params["exit_loc"] = profile.exitLocSpec.trim()
            if (profile.exitLocSecs != 60) params["exit_secs"] = profile.exitLocSecs.toString()
        }
        if (!profile.domesticIrDirect) params["ir_direct"] = "0"
        if (profile.blockAdsAndTrackers) params["adblock"] = "1"
        if (profile.routeDirect.isNotBlank() && profile.routeDirect != "private") {
            params["route_direct"] = profile.routeDirect.trim()
        }
        if (profile.routeBlock.isNotBlank()) params["route_block"] = profile.routeBlock.trim()
        // Sniffing and reprovision are not in the `aether://` schema the core itself understands,
        // but a profile exported from Arena must come back the way it left. Both keys are read back
        // below (and `route_sniff` also exists in the core's own query form).
        if (!profile.routeSniff) params["route_sniff"] = "0"
        // The window travels whether or not sniffing is currently on. It used to be written only
        // when `routeSniff == true`, so a profile with sniffing off and a 900 ms window exported
        // `route_sniff=0` alone and came back reading the 150 ms default -- a round trip that
        // silently changed a stored value.
        if (profile.routeSniffMs != DEFAULT_ROUTE_SNIFF_MS) {
            params["route_sniff_ms"] = profile.routeSniffMs
                .coerceIn(MIN_ROUTE_SNIFF_MS, MAX_ROUTE_SNIFF_MS)
                .toString()
        }
        if (profile.torCountry.isNotBlank()) params["tor_country"] = profile.torCountry.trim().uppercase()
        if (!profile.autoReprovision) params["reprovision"] = "0"
        if (profile.upstreamProxy.isNotBlank()) params["upstream"] = profile.upstreamProxy.trim()
        if (profile.useShroudlyFrontEnd) {
            params["shroudly"] = "1"
            if (profile.shroudlyProfileStrategy != ShroudlyStrategyPreset.AUTO) {
                params["shroudly_strat"] = profile.shroudlyProfileStrategy.name.lowercase()
            }
        }

        if (profile.apiHost.isNotBlank()) params["api_host"] = profile.apiHost.trim()
        if (profile.apiSni.isNotBlank()) params["api_sni"] = profile.apiSni.trim()
        if (profile.apiAddress.isNotBlank()) params["api_addr"] = profile.apiAddress.trim()

        // Zero Trust team & gateway flag (enrollment tokens/secrets intentionally omitted!)
        if (profile.ztEnabled && profile.ztTeamName.isNotBlank()) {
            params["team"] = profile.ztTeamName.trim()
            if (profile.ztGateway) params["gateway"] = "1"
        }

        if (profile.extraCliFlags.isNotBlank()) {
            params["extra"] = profile.extraCliFlags.trim()
        }

        val queryString = params.entries.joinToString("&") { (k, v) ->
            "${urlEncodeComponent(k)}=${urlEncodeComponent(v)}"
        }
        val fragment = profile.name.trim().takeIf { it.isNotEmpty() }?.let {
            "#${urlEncodeComponent(it)}"
        }.orEmpty()

        return "aether://$authority?$queryString$fragment"
    }

    /**
     * Legacy Base64 JSON exporter (`arena://profile/<b64>`) retained for backward compatibility.
     */
    fun exportLegacyArenaUri(profile: ArenaProfile): String {
        val sanitized = profile.copy(
            ztAccessToken = "",
            ztClientSecret = "",
            gephPlusSecret = ""
        )
        val raw = json.encodeToString(sanitized).toByteArray(Charsets.UTF_8)
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        return "arena://profile/$b64"
    }

    /**
     * Unified importer supporting:
     * 1. `aether://<ip:port|auto>?protocol=...&scan=...&ip=...#<name>` (including HTML `&amp;`)
     * 2. Direct `aether` CLI commands (`aether --protocol wg --scan balanced --ip v4 --peer ...`)
     * 3. Legacy `arena://profile/<base64>` links and raw JSON objects
     */
    fun importProfileText(input: String, customName: String = ""): Result<ArenaProfile> = runCatching {
        val trimmed = input.trim()
        require(trimmed.isNotEmpty()) { "Empty profile input" }

        val parsed = when {
            trimmed.startsWith("aether://", ignoreCase = true) -> {
                parseAetherUri(trimmed, customName).getOrThrow()
            }
            looksLikeCliCommand(trimmed) -> {
                parseCliCommand(trimmed, customName).getOrThrow()
            }
            trimmed.startsWith("arena://profile/", ignoreCase = true) -> {
                val b64 = trimmed.substring("arena://profile/".length).substringBefore("?").trim()
                val payload = String(Base64.getUrlDecoder().decode(b64), Charsets.UTF_8)
                json.decodeFromString<ArenaProfile>(payload)
            }
            trimmed.startsWith("arena://", ignoreCase = true) -> {
                val b64 = trimmed.substring("arena://".length).substringAfterLast("/").trim()
                val payload = String(Base64.getUrlDecoder().decode(b64), Charsets.UTF_8)
                json.decodeFromString<ArenaProfile>(payload)
            }
            trimmed.startsWith("{") -> {
                json.decodeFromString<ArenaProfile>(trimmed)
            }
            else -> {
                val payload = String(Base64.getUrlDecoder().decode(trimmed), Charsets.UTF_8)
                json.decodeFromString<ArenaProfile>(payload)
            }
        }

        val finalName = customName.trim().ifBlank { parsed.name.trim() }.ifBlank {
            defaultGeneratedProfileName(parsed)
        }
        parsed.copy(
            id = UUID.randomUUID().toString(),
            name = finalName
        )
    }

    /**
     * Parses `aether://<host:port|auto>?protocol=wg&scan=balanced&ip=v4#ty` into an [ArenaProfile].
     */
    fun parseAetherUri(rawUri: String, customName: String = ""): Result<ArenaProfile> = runCatching {
        val cleaned = rawUri.trim().replace("&amp;", "&")
        require(cleaned.startsWith("aether://", ignoreCase = true)) {
            "URI must start with aether://"
        }

        val withoutScheme = cleaned.substring("aether://".length)
        val fragmentRaw = withoutScheme.substringAfter('#', "")
        val beforeFragment = withoutScheme.substringBefore('#')
        val queryRaw = beforeFragment.substringAfter('?', "")
        val authority = beforeFragment.substringBefore('?').trim().trimEnd('/')

        val params = LinkedHashMap<String, String>()
        if (queryRaw.isNotBlank()) {
            for (pair in queryRaw.split('&')) {
                if (pair.isBlank()) continue
                val key = urlDecodeComponent(pair.substringBefore('=')).trim().lowercase()
                val value = if ('=' in pair) urlDecodeComponent(pair.substringAfter('=')) else "1"
                if (key.isNotEmpty()) params[key] = value
            }
        }

        val carrierParam = params["carrier"]?.lowercase()
        val forceH2 = carrierParam == "h2" || carrierParam == "http2" ||
            isTruthy(params["h2"]) || isTruthy(params["http2"])

        val protoRaw = (params["protocol"] ?: params["proto"] ?: "masque").trim().lowercase()
        var protocol = parseProtocolToken(protoRaw, forceH2)

        val scanMode = parseScanModeToken(params["scan"]) ?: ScanMode.BALANCED
        val ipStack = parseIpStackToken(params["ip"]) ?: IpStackMode.IPV4

        val peerFromAuthority = authority.takeIf {
            it.isNotBlank() && !it.equals("auto", ignoreCase = true) && !it.equals("scan", ignoreCase = true)
        } ?: params["peer"]?.trim().orEmpty()

        val explicitWiwOuter = (params["wiw_outer"] ?: params["wiw-outer"]).orEmpty().trim()
        val explicitWiwInner = (params["wiw_inner"] ?: params["wiw-inner"]).orEmpty().trim()
        val explicitGoolPeer = (params["gool_peer"] ?: params["gool-peer"]).orEmpty().trim()
        val explicitMimOuter = (params["mim_outer"] ?: params["mim-outer"]).orEmpty().trim()
        val explicitMimInner = (params["mim_inner"] ?: params["mim-inner"]).orEmpty().trim()
        val genericOuter = params["outer"].orEmpty().trim()
        val genericInner = params["inner"].orEmpty().trim()

        val modeParam = params["mode"]?.trim()?.lowercase().orEmpty()
        val forceClassicGool = modeParam in setOf("classic", "wiw", "wg") ||
            explicitWiwOuter.isNotEmpty() ||
            explicitWiwInner.isNotEmpty()

        if (protocol == AetherProtocol.GOOL) {
            val candidateOuter = genericOuter.ifBlank { peerFromAuthority }
            val explicitMasqueCarrier = forceH2 ||
                carrierParam in setOf("h3", "quic", "masque") ||
                explicitGoolPeer.isNotEmpty()
            if (forceClassicGool ||
                (!explicitMasqueCarrier && ArenaEndpointUtils.isWireGuardOnlyEndpoint(candidateOuter))
            ) {
                protocol = AetherProtocol.GOOL_CLASSIC
            }
        }

        val masqueUseH2MultiHop = forceH2 &&
            (protocol == AetherProtocol.GOOL || protocol == AetherProtocol.MASQUE_IN_MASQUE)

        val resolvedCustomPeer: String
        val resolvedGoolInner: String
        val resolvedWiwOuter: String
        val resolvedWiwInner: String
        val resolvedMimOuter: String
        val resolvedMimInner: String

        when (protocol) {
            AetherProtocol.GOOL_CLASSIC -> {
                resolvedCustomPeer = ""
                resolvedGoolInner = ""
                resolvedWiwOuter = explicitWiwOuter.ifBlank { genericOuter }.ifBlank { peerFromAuthority }
                resolvedWiwInner = explicitWiwInner.ifBlank { genericInner }
                resolvedMimOuter = ""
                resolvedMimInner = ""
            }
            AetherProtocol.GOOL -> {
                resolvedCustomPeer = genericOuter.ifBlank { peerFromAuthority }
                resolvedGoolInner = explicitGoolPeer.ifBlank { genericInner }
                resolvedWiwOuter = ""
                resolvedWiwInner = ""
                resolvedMimOuter = ""
                resolvedMimInner = ""
            }
            AetherProtocol.MASQUE_IN_MASQUE -> {
                resolvedCustomPeer = ""
                resolvedGoolInner = ""
                resolvedWiwOuter = ""
                resolvedWiwInner = ""
                resolvedMimOuter = explicitMimOuter.ifBlank { genericOuter }.ifBlank { peerFromAuthority }
                resolvedMimInner = explicitMimInner.ifBlank { genericInner }
            }
            else -> {
                resolvedCustomPeer = peerFromAuthority.ifBlank { genericOuter }
                resolvedGoolInner = explicitGoolPeer
                resolvedWiwOuter = explicitWiwOuter
                resolvedWiwInner = explicitWiwInner
                resolvedMimOuter = explicitMimOuter
                resolvedMimInner = explicitMimInner
            }
        }

        val quickReconnect = params["quick_reconnect"]?.let { isTruthy(it) }
            ?: params["quick-reconnect"]?.let { isTruthy(it) }
            ?: true

        val lockPeer = isTruthy(params["lock_peer"]) || isTruthy(params["lock-peer"])
        val quicV2 = params["quic_v2"]?.let { isTruthy(it) }
            ?: params["quic-v2"]?.let { isTruthy(it) }
            ?: true

        val noizeProfile = parseNoizeToken(params["noize"])

        val echRaw = params["ech"]?.trim().orEmpty()
        val (echMode, echCustom) = when {
            echRaw.isEmpty() || echRaw.equals("off", ignoreCase = true) || echRaw == "0" ->
                EchMode.OFF to ""
            echRaw.equals("auto", ignoreCase = true) || echRaw == "1" ->
                EchMode.AUTO to ""
            else -> EchMode.CUSTOM_BASE64 to echRaw
        }

        val tlsPreset = when (params["tls"]?.lowercase()) {
            "firefox", "ff" -> TlsFingerprintPreset.FIREFOX_LIKE
            "pq", "post_quantum", "post-quantum", "mlkem" -> TlsFingerprintPreset.POST_QUANTUM
            "custom" -> TlsFingerprintPreset.CUSTOM
            else -> TlsFingerprintPreset.CHROME_DEFAULT
        }

        val torChain = when (params["tor"]?.lowercase()) {
            "1", "true", "chain", "inside" -> TorChainMode.CHAIN_INSIDE_TUNNEL
            "reverse", "outside" -> TorChainMode.REVERSE_OUTSIDE_TUNNEL
            else -> TorChainMode.OFF
        }
        val torBridges = when (params["tor_bridges"]?.lowercase()) {
            "1", "true", "forced" -> TorBridgeMode.FORCED_BRIDGES
            "0", "false", "off", "disabled" -> TorBridgeMode.DISABLED
            "manual" -> TorBridgeMode.MANUAL
            else -> TorBridgeMode.AUTO
        }

        val psiphonChain = when (params["psiphon"]?.lowercase()) {
            "1", "true", "chain", "inside" -> PsiphonChainMode.CHAIN_INSIDE_TUNNEL
            "reverse", "outside" -> PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL
            else -> PsiphonChainMode.OFF
        }

        val gephChain = when (params["geph"]?.lowercase()) {
            "1", "true", "chain", "inside" -> GephChainMode.CHAIN_INSIDE_TUNNEL
            "reverse", "outside" -> GephChainMode.REVERSE_OUTSIDE_TUNNEL
            else -> GephChainMode.OFF
        }

        val teamName = (params["team"] ?: params["organization"]).orEmpty().trim()
        val decodedFragmentName = fragmentRaw.takeIf { it.isNotBlank() }
            ?.let { urlDecodeComponent(it).trim() }
            .orEmpty()

        val draft = ArenaProfile(
            id = UUID.randomUUID().toString(),
            name = customName.trim().ifBlank { decodedFragmentName },
            protocol = protocol,
            masqueUseH2ForMultiHop = masqueUseH2MultiHop,
            quicV2Opener = quicV2,
            scanMode = scanMode,
            ipStack = ipStack,
            noizeProfile = noizeProfile,
            quickReconnect = quickReconnect,
            skipDataCheck = isTruthy(params["no_data_check"]) || isTruthy(params["no-data-check"]),
            fragmentEnabled = isTruthy(params["fragment"]),
            fragmentSize = params["fragment_size"] ?: params["fragment-size"] ?: "8-16",
            fragmentDelay = params["fragment_delay"] ?: params["fragment-delay"] ?: "2-10",
            customPeer = resolvedCustomPeer,
            lockPeerNoRescan = lockPeer,
            h2Peer = params["h2_peer"] ?: params["h2-peer"] ?: "",
            wgPeer = params["wg_peer"] ?: params["wg-peer"] ?: "",
            goolInnerPeer = resolvedGoolInner,
            wiwOuterPeer = resolvedWiwOuter,
            wiwInnerPeer = resolvedWiwInner,
            mimOuterPeer = resolvedMimOuter,
            mimInnerPeer = resolvedMimInner,
            extraCliFlags = params["extra"].orEmpty(),
            startupSecs = (params["startup_secs"]?.toIntOrNull() ?: 30).coerceIn(5, 180),
            validateSecs = (params["validate_secs"]?.toIntOrNull() ?: 10).coerceIn(3, 60),
            reconnectSecs = (params["reconnect_secs"]?.toIntOrNull() ?: 2).coerceIn(1, 60),
            wgKeepaliveSecs = (params["keepalive"]?.toIntOrNull() ?: 15).coerceIn(3, 120),
            noProfileRetry = isTruthy(params["no_profile_retry"]),
            masqueSni = params["sni"] ?: params["masque_sni"] ?: "",
            tlsVerify = isTruthy(params["tls_verify"]),
            echMode = echMode,
            echCustomBase64 = echCustom,
            echDns = params["ech_dns"].orEmpty(),
            echDomain = params["ech_domain"].orEmpty(),
            tlsPreset = tlsPreset,
            tlsGroups = params["tls_groups"].orEmpty(),
            tlsKeyShares = params["tls_key_shares"].orEmpty(),
            tls13Ciphers = params["tls13_ciphers"].orEmpty(),
            tls12Ciphers = params["tls_ciphers"].orEmpty(),
            tlsSigAlgs = params["tls_sigalgs"].orEmpty(),
            tlsCertCompression = params["tls_cert_comp"].orEmpty(),
            tlsAlps = params["tls_alps"].orEmpty(),
            torChainMode = torChain,
            torBridgeMode = torBridges,
            torManualBridges = params["tor_bridge_lines"].orEmpty(),
            torRelays = params["tor_relays"] ?: "auto",
            torRelayPorts = params["tor_ports"] ?: "web",
            psiphonChainMode = psiphonChain,
            psiphonFrontingMode = params["psiphon_mode"] ?: "auto",
            psiphonRegion = params["psiphon_region"].orEmpty().uppercase(),
            psiphonCdnSni = params["psiphon_sni"].orEmpty(),
            gephChainMode = gephChain,
            gephRegion = (params["geph_region"] ?: params["geph-region"]).orEmpty().uppercase(),
            gephDirectExit = (params["geph_direct"] ?: params["geph-direct"]).orEmpty().trim(),
            gephForceTcpBridges = isTruthy(params["geph_tcp"]) || isTruthy(params["geph-tcp"]),
            exitLocSpec = params["exit_loc"].orEmpty(),
            exitLocSecs = (params["exit_secs"]?.toIntOrNull() ?: 60).coerceIn(15, 3600),
            domesticIrDirect = params["ir_direct"]?.let { isTruthy(it) } ?: true,
            blockAdsAndTrackers = isTruthy(params["adblock"]),
            routeDirect = params["route_direct"] ?: "private",
            routeBlock = params["route_block"].orEmpty(),
            routeSniff = params["route_sniff"]?.let { isTruthy(it) } ?: true,
            routeSniffMs = (params["route_sniff_ms"]?.toIntOrNull() ?: DEFAULT_ROUTE_SNIFF_MS)
                .coerceIn(MIN_ROUTE_SNIFF_MS, MAX_ROUTE_SNIFF_MS),
            torCountry = params["tor_country"].orEmpty().trim().uppercase(),
            autoReprovision = params["reprovision"]?.let { isTruthy(it) } ?: true,
            upstreamProxy = params["upstream"].orEmpty(),
            useShroudlyFrontEnd = isTruthy(params["shroudly"]),
            shroudlyProfileStrategy = params["shroudly_strat"]?.let { raw ->
                ShroudlyStrategyPreset.entries.firstOrNull { it.name.equals(raw.trim(), ignoreCase = true) }
            } ?: ShroudlyStrategyPreset.AUTO,
            apiHost = params["api_host"].orEmpty(),
            apiSni = params["api_sni"].orEmpty(),
            apiAddress = params["api_addr"].orEmpty(),
            ztEnabled = teamName.isNotEmpty(),
            ztTeamName = teamName,
            ztGateway = isTruthy(params["gateway"])
        )

        draft.copy(
            name = draft.name.ifBlank { defaultGeneratedProfileName(draft) }
        )
    }

    /**
     * Parses a direct `aether` command line (e.g.
     * `aether --protocol wg --scan balanced --ip v4 --peer 162.159.195.11:946 --quick-reconnect`)
     * into a full [ArenaProfile].
     */
    fun parseCliCommand(rawCommand: String, customName: String = ""): Result<ArenaProfile> = runCatching {
        val normalized = rawCommand
            .replace("\\\r\n", " ")
            .replace("\\\n", " ")
            .trim()
        require(normalized.isNotEmpty()) { "Command cannot be empty" }

        // Extract optional trailing `# Profile Name` comment outside quotes
        val (commandPart, trailingCommentName) = splitUnquotedHashComment(normalized)
        val rawTokens = tokenizeShellArgs(commandPart)
        require(rawTokens.isNotEmpty()) { "No CLI flags found" }

        // Strip leading `sudo`, `env`, `KEY=VALUE`, and `aether` / `./aether` binary name
        var startIdx = 0
        while (startIdx < rawTokens.size) {
            val tok = rawTokens[startIdx]
            val lower = tok.substringAfterLast('/').substringAfterLast('\\').lowercase()
            when {
                lower == "sudo" || lower == "env" -> startIdx++
                !tok.startsWith("-") && '=' in tok -> startIdx++
                lower == "aether" || lower == "aether.exe" -> {
                    startIdx++
                    break
                }
                else -> break
            }
        }

        val tokens = rawTokens.subList(startIdx, rawTokens.size)
        require(tokens.isNotEmpty()) { "Command has no flags after binary name" }

        // Expand `--flag=value` into `["--flag", "value"]`
        val args = mutableListOf<String>()
        for (tok in tokens) {
            if (tok.startsWith("--") && '=' in tok) {
                args.add(tok.substringBefore('='))
                args.add(tok.substringAfter('='))
            } else {
                args.add(tok)
            }
        }

        var draft = ArenaProfile(id = UUID.randomUUID().toString(), name = "")
        var explicitH2: Boolean? = null
        var hasCustomTlsFlags = false
        val manualBridgeLines = mutableListOf<String>()
        val extraFlags = mutableListOf<String>()

        var i = 0
        fun nextVal(flag: String): String {
            require(i + 1 < args.size) { "Missing value after $flag" }
            i++
            return args[i]
        }

        while (i < args.size) {
            when (val flag = args[i]) {
                "--protocol" -> {
                    val v = nextVal(flag).trim().lowercase()
                    val parsedProto = parseProtocolToken(v, explicitH2 == true)
                    val keepWiwClassic = parsedProto == AetherProtocol.GOOL &&
                        (draft.wiwOuterPeer.isNotBlank() || draft.wiwInnerPeer.isNotBlank())
                    draft = draft.copy(
                        protocol = if (keepWiwClassic) AetherProtocol.GOOL_CLASSIC else parsedProto
                    )
                }
                "--wg", "--wireguard", "--warp" -> draft = draft.copy(protocol = AetherProtocol.WIREGUARD)
                "--masque" -> draft = draft.copy(
                    protocol = if (explicitH2 == true) AetherProtocol.MASQUE_H2 else AetherProtocol.MASQUE_H3
                )
                "--gool" -> {
                    val keepWiwClassic = draft.wiwOuterPeer.isNotBlank() || draft.wiwInnerPeer.isNotBlank()
                    draft = draft.copy(
                        protocol = if (keepWiwClassic) AetherProtocol.GOOL_CLASSIC else AetherProtocol.GOOL,
                        masqueUseH2ForMultiHop = explicitH2 == true
                    )
                }
                "--wiw", "--gool-classic" -> draft = draft.copy(protocol = AetherProtocol.GOOL_CLASSIC)
                "--mim", "--masque-in-masque" -> draft = draft.copy(
                    protocol = AetherProtocol.MASQUE_IN_MASQUE,
                    masqueUseH2ForMultiHop = explicitH2 == true
                )
                "--tor-only" -> draft = draft.copy(protocol = AetherProtocol.TOR_ONLY)
                "--psiphon-only" -> draft = draft.copy(protocol = AetherProtocol.PSIPHON_ONLY)
                "--geph-only" -> draft = draft.copy(protocol = AetherProtocol.GEPH_ONLY)

                "--h2", "--http2" -> {
                    explicitH2 = true
                    draft = when (draft.protocol) {
                        AetherProtocol.MASQUE_H3 -> draft.copy(protocol = AetherProtocol.MASQUE_H2)
                        AetherProtocol.GOOL, AetherProtocol.MASQUE_IN_MASQUE ->
                            draft.copy(masqueUseH2ForMultiHop = true)
                        else -> draft
                    }
                }
                "--h3", "--quic" -> {
                    explicitH2 = false
                    draft = when (draft.protocol) {
                        AetherProtocol.MASQUE_H2 -> draft.copy(protocol = AetherProtocol.MASQUE_H3)
                        AetherProtocol.GOOL, AetherProtocol.MASQUE_IN_MASQUE ->
                            draft.copy(masqueUseH2ForMultiHop = false)
                        else -> draft
                    }
                }
                "--no-quic-v2" -> draft = draft.copy(quicV2Opener = false)

                "--scan" -> {
                    val m = parseScanModeToken(nextVal(flag))
                        ?: error("Unknown --scan mode")
                    draft = draft.copy(scanMode = m)
                }
                "--turbo" -> draft = draft.copy(scanMode = ScanMode.TURBO)
                "--balanced" -> draft = draft.copy(scanMode = ScanMode.BALANCED)
                "--thorough" -> draft = draft.copy(scanMode = ScanMode.THOROUGH)
                "--verified", "--stealth" -> draft = draft.copy(scanMode = ScanMode.VERIFIED)
                "--ironclad" -> draft = draft.copy(scanMode = ScanMode.IRONCLAD)

                "--ip" -> {
                    val ip = parseIpStackToken(nextVal(flag))
                        ?: error("Unknown --ip stack value")
                    draft = draft.copy(ipStack = ip)
                }
                "-4" -> draft = draft.copy(ipStack = IpStackMode.IPV4)
                "-6" -> draft = draft.copy(ipStack = IpStackMode.IPV6)
                "--dual" -> draft = draft.copy(ipStack = IpStackMode.DUAL)

                "--quick-reconnect" -> draft = draft.copy(quickReconnect = true)
                "--no-quick-reconnect" -> draft = draft.copy(quickReconnect = false)

                "--peer" -> draft = draft.copy(customPeer = nextVal(flag).trim())
                "--lock-peer" -> draft = draft.copy(lockPeerNoRescan = true)
                "--h2-peer" -> draft = draft.copy(h2Peer = nextVal(flag).trim())
                "--wg-peer" -> draft = draft.copy(wgPeer = nextVal(flag).trim())
                "--gool-peer" -> draft = draft.copy(
                    protocol = AetherProtocol.GOOL,
                    goolInnerPeer = nextVal(flag).trim()
                )
                "--wiw-outer", "--gool-outer", "--outer-peer" ->
                    draft = draft.copy(
                        protocol = AetherProtocol.GOOL_CLASSIC,
                        wiwOuterPeer = nextVal(flag).trim()
                    )
                "--wiw-inner", "--gool-inner", "--inner-peer" ->
                    draft = draft.copy(
                        protocol = AetherProtocol.GOOL_CLASSIC,
                        wiwInnerPeer = nextVal(flag).trim()
                    )
                "--wiw-peers", "--gool-peers" -> {
                    val rawList = nextVal(flag).trim()
                    if (!rawList.equals("auto", ignoreCase = true) && !rawList.equals("scan", ignoreCase = true)) {
                        val parts = rawList.split(',', ';').map { it.trim() }.filter { it.isNotEmpty() }
                        draft = draft.copy(
                            protocol = AetherProtocol.GOOL_CLASSIC,
                            wiwOuterPeer = parts.getOrNull(0).orEmpty(),
                            wiwInnerPeer = parts.getOrNull(1).orEmpty()
                        )
                    } else {
                        draft = draft.copy(protocol = AetherProtocol.GOOL_CLASSIC)
                    }
                }
                "--wiw-scan", "--gool-scan" ->
                    draft = draft.copy(protocol = AetherProtocol.GOOL_CLASSIC)
                "--mim-outer" -> draft = draft.copy(
                    protocol = AetherProtocol.MASQUE_IN_MASQUE,
                    mimOuterPeer = nextVal(flag).trim()
                )
                "--mim-inner" -> draft = draft.copy(
                    protocol = AetherProtocol.MASQUE_IN_MASQUE,
                    mimInnerPeer = nextVal(flag).trim()
                )
                "--mim-peers" -> {
                    val rawList = nextVal(flag).trim()
                    if (!rawList.equals("auto", ignoreCase = true) && !rawList.equals("scan", ignoreCase = true)) {
                        val parts = rawList.split(',', ';').map { it.trim() }.filter { it.isNotEmpty() }
                        draft = draft.copy(
                            protocol = AetherProtocol.MASQUE_IN_MASQUE,
                            mimOuterPeer = parts.getOrNull(0).orEmpty(),
                            mimInnerPeer = parts.getOrNull(1).orEmpty()
                        )
                    } else {
                        draft = draft.copy(protocol = AetherProtocol.MASQUE_IN_MASQUE)
                    }
                }
                "--mim-scan" -> draft = draft.copy(protocol = AetherProtocol.MASQUE_IN_MASQUE)

                "--noize" -> draft = draft.copy(noizeProfile = parseNoizeToken(nextVal(flag)))
                "--no-data-check" -> draft = draft.copy(skipDataCheck = true)
                "--startup-secs" -> draft = draft.copy(
                    startupSecs = (nextVal(flag).toIntOrNull() ?: 30).coerceIn(5, 180)
                )
                "--validate-secs" -> draft = draft.copy(
                    validateSecs = (nextVal(flag).toIntOrNull() ?: 10).coerceIn(3, 60)
                )
                "--reconnect-secs" -> draft = draft.copy(
                    reconnectSecs = (nextVal(flag).toIntOrNull() ?: 2).coerceIn(1, 60)
                )
                "--keepalive" -> draft = draft.copy(
                    wgKeepaliveSecs = (nextVal(flag).toIntOrNull() ?: 15).coerceIn(3, 120)
                )
                "--no-profile-retry" -> draft = draft.copy(noProfileRetry = true)

                "--fragment" -> draft = draft.copy(fragmentEnabled = true)
                "--no-fragment" -> draft = draft.copy(fragmentEnabled = false)
                "--fragment-size" -> draft = draft.copy(
                    fragmentEnabled = true,
                    fragmentSize = nextVal(flag).trim()
                )
                "--fragment-delay" -> draft = draft.copy(
                    fragmentEnabled = true,
                    fragmentDelay = nextVal(flag).trim()
                )

                "--masque-sni", "--sni" -> draft = draft.copy(masqueSni = nextVal(flag).trim())
                "--tls-verify" -> draft = draft.copy(tlsVerify = true)
                "--ech" -> {
                    val v = if (i + 1 < args.size && !args[i + 1].startsWith("-")) {
                        nextVal(flag).trim()
                    } else {
                        "auto"
                    }
                    draft = if (v.equals("auto", ignoreCase = true)) {
                        draft.copy(echMode = EchMode.AUTO)
                    } else if (v.equals("off", ignoreCase = true) || v == "0") {
                        draft.copy(echMode = EchMode.OFF, echCustomBase64 = "")
                    } else {
                        draft.copy(echMode = EchMode.CUSTOM_BASE64, echCustomBase64 = v)
                    }
                }
                "--ech-dns" -> draft = draft.copy(echDns = nextVal(flag).trim())
                "--ech-domain" -> draft = draft.copy(echDomain = nextVal(flag).trim())

                "--tls-groups" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tlsGroups = nextVal(flag).trim())
                }
                "--tls-key-shares" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tlsKeyShares = nextVal(flag).trim())
                }
                "--tls13-ciphers" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tls13Ciphers = nextVal(flag).trim())
                }
                // `--tls12-ciphers` is the spelling the profile editor prints next to this field;
                // it used to be accepted by nothing, so an imported line that used it reached the
                // core as an unknown option and the session never started.
                "--tls-ciphers", "--tls12-ciphers" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tls12Ciphers = nextVal(flag).trim())
                }
                "--tls-sigalgs" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tlsSigAlgs = nextVal(flag).trim())
                }
                "--tls-cert-compression" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tlsCertCompression = nextVal(flag).trim())
                }
                "--tls-alps" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tlsAlps = nextVal(flag).trim())
                }
                "--tls-trust-anchors" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tlsTrustAnchors = nextVal(flag).trim())
                }
                "--tls-server-padding" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(tlsServerPadding = nextVal(flag).trim())
                }
                "--disable-grease" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(disableGrease = true)
                }
                "--enable-grease-sigalgs" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(enableGreaseSigAlgs = true)
                }
                "--enable-ech-grease" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(enableEchGrease = true)
                }
                "--disable-ocsp-stapling" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(disableOcspStapling = true)
                }
                "--disable-sct" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(disableSct = true)
                }
                "--disable-session-ticket" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(disableSessionTicket = true)
                }
                "--disable-extension-permutation" -> {
                    hasCustomTlsFlags = true
                    draft = draft.copy(disableExtensionPermutation = true)
                }

                "--tor" -> draft = draft.copy(torChainMode = TorChainMode.CHAIN_INSIDE_TUNNEL)
                "--tor-reverse" -> draft = draft.copy(torChainMode = TorChainMode.REVERSE_OUTSIDE_TUNNEL)
                "--tor-bridges" -> draft = draft.copy(torBridgeMode = TorBridgeMode.FORCED_BRIDGES)
                "--no-tor-bridges" -> draft = draft.copy(torBridgeMode = TorBridgeMode.DISABLED)
                "--tor-bridge" -> {
                    manualBridgeLines.add(nextVal(flag))
                    draft = draft.copy(torBridgeMode = TorBridgeMode.MANUAL)
                }
                "--tor-relays" -> draft = draft.copy(torRelays = nextVal(flag).trim())
                "--tor-relay-ports" -> draft = draft.copy(torRelayPorts = nextVal(flag).trim())

                "--psiphon" -> draft = draft.copy(psiphonChainMode = PsiphonChainMode.CHAIN_INSIDE_TUNNEL)
                "--psiphon-reverse" -> draft = draft.copy(psiphonChainMode = PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL)
                "--psiphon-mode" -> draft = draft.copy(psiphonFrontingMode = nextVal(flag).trim())
                "--psiphon-region" -> draft = draft.copy(psiphonRegion = nextVal(flag).trim().uppercase())
                "--psiphon-cdn-sets" -> draft = draft.copy(psiphonCdnSets = nextVal(flag).trim())
                "--psiphon-cdn-ips" -> draft = draft.copy(psiphonCdnIps = nextVal(flag).trim())
                "--psiphon-cdn-sni" -> draft = draft.copy(psiphonCdnSni = nextVal(flag).trim())

                "--geph" -> draft = draft.copy(gephChainMode = GephChainMode.CHAIN_INSIDE_TUNNEL)
                "--geph-reverse" -> draft = draft.copy(gephChainMode = GephChainMode.REVERSE_OUTSIDE_TUNNEL)
                "--geph-region" -> draft = draft.copy(gephRegion = nextVal(flag).trim().uppercase())
                "--geph-direct-exit" -> draft = draft.copy(gephDirectExit = nextVal(flag).trim())
                "--geph-force-tcp" -> draft = draft.copy(gephForceTcpBridges = true)

                "--exit-loc" -> draft = draft.copy(exitLocSpec = nextVal(flag).trim())
                "--exit-loc-secs" -> draft = draft.copy(
                    exitLocSecs = (nextVal(flag).toIntOrNull() ?: 60).coerceIn(15, 3600)
                )
                "--route-direct" -> draft = draft.copy(routeDirect = nextVal(flag).trim())
                "--route-block" -> draft = draft.copy(routeBlock = nextVal(flag).trim())
                // Recognised here so an imported command line round-trips through the profile
                // instead of landing in `extraCliFlags` verbatim (which the core would have
                // refused as `unknown option`, killing the session before it started).
                "--route-sniff" -> draft = draft.copy(routeSniff = true)
                "--no-route-sniff" -> draft = draft.copy(routeSniff = false)
                // `--route-sniff-ms` sets the *window*, not the switch. It used to set
                // `routeSniff = true` as well, so `--no-route-sniff --route-sniff-ms 250` came back
                // with sniffing on: the same command line meant different things depending on which
                // flag came last, and the editor emits exactly that pair when the user turns
                // sniffing off but leaves a window configured.
                "--route-sniff-ms" -> draft = draft.copy(
                    routeSniffMs = (nextVal(flag).toIntOrNull() ?: DEFAULT_ROUTE_SNIFF_MS)
                        .coerceIn(MIN_ROUTE_SNIFF_MS, MAX_ROUTE_SNIFF_MS)
                )
                "--tor-country" -> draft = draft.copy(torCountry = nextVal(flag).trim().uppercase())
                "--reprovision", "--auto-reprovision" -> draft = draft.copy(autoReprovision = true)
                "--no-reprovision" -> draft = draft.copy(autoReprovision = false)
                "--upstream" -> draft = draft.copy(upstreamProxy = nextVal(flag).trim())

                "--api-host" -> draft = draft.copy(apiHost = nextVal(flag).trim())
                "--api-sni" -> draft = draft.copy(apiSni = nextVal(flag).trim())
                "--api-address" -> draft = draft.copy(apiAddress = nextVal(flag).trim())

                "--team", "--organization" -> {
                    val t = nextVal(flag).trim()
                    draft = draft.copy(ztEnabled = t.isNotEmpty(), ztTeamName = t)
                }
                "--access-token" -> draft = draft.copy(
                    ztEnabled = true,
                    ztAuthMode = ZeroTrustAuthMode.TOKEN,
                    ztAccessToken = nextVal(flag).trim()
                )
                "--access-id" -> draft = draft.copy(
                    ztEnabled = true,
                    ztAuthMode = ZeroTrustAuthMode.SERVICE_TOKEN,
                    ztClientId = nextVal(flag).trim()
                )
                "--access-secret" -> draft = draft.copy(
                    ztEnabled = true,
                    ztAuthMode = ZeroTrustAuthMode.SERVICE_TOKEN,
                    ztClientSecret = nextVal(flag).trim()
                )
                "--access-email" -> draft = draft.copy(ztEmail = nextVal(flag).trim())
                "--gateway" -> draft = draft.copy(ztGateway = true)

                // Ignore host-specific paths/listeners managed by Arena GlobalSettings
                "-b", "--bind", "--http-proxy", "--tor-bind", "--psiphon-bind", "--geph-bind",
                "--config", "--wg-config", "--masque-config", "--tor-dir", "--psiphon-dir", "--geph-dir",
                "--tor-pt", "--psiphon-bin", "--geph-bin", "--stats-secs", "--dns", "--perf", "--log-level" -> {
                    if (i + 1 < args.size) i++
                }
                "--stats", "--verbose" -> Unit

                else -> {
                    // Preserve any future/advanced flag + value verbatim
                    extraFlags.add(flag)
                    if (flag.startsWith("-") && i + 1 < args.size && !args[i + 1].startsWith("-")) {
                        extraFlags.add(nextVal(flag))
                    }
                }
            }
            i++
        }

        if (hasCustomTlsFlags) {
            draft = draft.copy(tlsPreset = TlsFingerprintPreset.CUSTOM)
        }
        if (manualBridgeLines.isNotEmpty()) {
            draft = draft.copy(torManualBridges = manualBridgeLines.joinToString("\n"))
        }
        if (extraFlags.isNotEmpty()) {
            draft = draft.copy(
                extraCliFlags = extraFlags.joinToString(" ") {
                    if (' ' in it) "\"$it\"" else it
                }
            )
        }

        val resolvedName = customName.trim()
            .ifBlank { trailingCommentName }
            .ifBlank { defaultGeneratedProfileName(draft) }

        draft.copy(name = resolvedName)
    }

    private fun looksLikeCliCommand(text: String): Boolean {
        val firstLine = text.lineSequence().firstOrNull { it.isNotBlank() }?.trim().orEmpty()
        val lower = firstLine.lowercase()
        return lower.startsWith("aether ") ||
            lower.startsWith("./aether ") ||
            lower.startsWith("sudo aether ") ||
            lower == "aether" ||
            firstLine.startsWith("--") ||
            firstLine.startsWith("-4") ||
            firstLine.startsWith("-6")
    }

    private fun parseProtocolToken(token: String, forceH2: Boolean): AetherProtocol =
        when (token.trim().lowercase()) {
            "wg", "wireguard", "warp" -> AetherProtocol.WIREGUARD
            "masque-h2", "h2", "http2" -> AetherProtocol.MASQUE_H2
            "masque", "masque-h3", "h3", "quic" ->
                if (forceH2) AetherProtocol.MASQUE_H2 else AetherProtocol.MASQUE_H3
            "gool" -> AetherProtocol.GOOL
            "wiw", "gool-classic", "gool_classic" -> AetherProtocol.GOOL_CLASSIC
            "mim", "masque-in-masque", "masque_in_masque" -> AetherProtocol.MASQUE_IN_MASQUE
            "tor", "tor-only", "tor_only" -> AetherProtocol.TOR_ONLY
            "psiphon", "psiphon-only", "psiphon_only" -> AetherProtocol.PSIPHON_ONLY
            "geph", "geph5", "geph-only", "geph_only" -> AetherProtocol.GEPH_ONLY
            else -> error("Unsupported protocol '$token'")
        }

    private fun parseScanModeToken(token: String?): ScanMode? = when (token?.trim()?.lowercase()) {
        null, "" -> null
        "turbo", "fast" -> ScanMode.TURBO
        "balanced", "default" -> ScanMode.BALANCED
        "thorough", "deep" -> ScanMode.THOROUGH
        "verified", "stealth" -> ScanMode.VERIFIED
        "ironclad" -> ScanMode.IRONCLAD
        else -> null
    }

    private fun parseIpStackToken(token: String?): IpStackMode? = when (token?.trim()?.lowercase()) {
        null, "" -> null
        "auto", "smart" -> IpStackMode.AUTO
        "v4", "ipv4", "4", "-4" -> IpStackMode.IPV4
        "v6", "ipv6", "6", "-6" -> IpStackMode.IPV6
        "both", "dual", "v4v6", "46", "--dual" -> IpStackMode.DUAL
        else -> null
    }

    private fun parseNoizeToken(token: String?): NoizeProfile = when (token?.trim()?.lowercase()) {
        null, "", "auto" -> NoizeProfile.AUTO
        "off", "none", "0" -> NoizeProfile.OFF
        "light" -> NoizeProfile.LIGHT
        "firewall" -> NoizeProfile.FIREWALL
        "balanced" -> NoizeProfile.BALANCED
        "gfw" -> NoizeProfile.GFW
        "aggressive" -> NoizeProfile.AGGRESSIVE
        else -> NoizeProfile.AUTO
    }

    private fun isTruthy(v: String?): Boolean =
        v != null && v.trim().lowercase() in setOf("1", "true", "yes", "on")

    private fun defaultGeneratedProfileName(profile: ArenaProfile): String {
        val gw = profile.effectiveGatewayDisplay()
        return if (gw.isNotBlank()) {
            "${profile.summaryBadge()} • $gw"
        } else {
            "${profile.summaryBadge()} (${profile.scanMode.flagValue})"
        }
    }

    private fun urlEncodeComponent(value: String): String =
        URLEncoder.encode(value, "UTF-8").replace("+", "%20")

    private fun urlDecodeComponent(value: String): String =
        runCatching { URLDecoder.decode(value, "UTF-8") }.getOrDefault(value)

    private fun splitUnquotedHashComment(input: String): Pair<String, String> {
        var inSingle = false
        var inDouble = false
        var escaped = false
        for (idx in input.indices) {
            val ch = input[idx]
            if (escaped) {
                escaped = false
                continue
            }
            when (ch) {
                '\\' -> if (!inSingle) escaped = true
                '\'' -> if (!inDouble) inSingle = !inSingle
                '"' -> if (!inSingle) inDouble = !inDouble
                '#' -> if (!inSingle && !inDouble && (idx == 0 || input[idx - 1].isWhitespace())) {
                    return input.substring(0, idx).trim() to input.substring(idx + 1).trim()
                }
            }
        }
        return input to ""
    }

    fun tokenizeShellArgs(command: String): List<String> {
        val out = mutableListOf<String>()
        val current = StringBuilder()
        var inSingle = false
        var inDouble = false
        var escaped = false

        for (ch in command) {
            if (escaped) {
                current.append(ch)
                escaped = false
                continue
            }
            when {
                ch == '\\' && !inSingle -> escaped = true
                ch == '\'' && !inDouble -> inSingle = !inSingle
                ch == '"' && !inSingle -> inDouble = !inDouble
                ch.isWhitespace() && !inSingle && !inDouble -> {
                    if (current.isNotEmpty()) {
                        out.add(current.toString())
                        current.clear()
                    }
                }
                else -> current.append(ch)
            }
        }
        if (current.isNotEmpty()) {
            out.add(current.toString())
        }
        return out
    }
}
