package com.arena.vpn.model

import kotlinx.serialization.Serializable
import java.util.UUID

@Serializable(with = AetherProtocolSerializer::class)
enum class AetherProtocol(val shortTitle: String, val badge: String) {
    MASQUE_H3("MASQUE • HTTP/3 (QUIC)", "MASQUE H3"),
    MASQUE_H2("MASQUE • HTTP/2 (TCP)", "MASQUE H2"),
    WIREGUARD("WireGuard WARP", "WireGuard"),
    GOOL("Gool (WG over MASQUE)", "Gool"),
    GOOL_CLASSIC("Gool Classic (WG-in-WG)", "Gool WiW"),
    MASQUE_IN_MASQUE("MASQUE-in-MASQUE (MiM)", "MiM"),
    TOR_ONLY("Tor Standalone", "Tor"),
    PSIPHON_ONLY("Psiphon Standalone", "Psiphon"),
    GEPH_ONLY("Geph5 Lifeline", "Geph5");

    val isMasqueBased: Boolean
        get() = this == MASQUE_H3 || this == MASQUE_H2 || this == GOOL || this == MASQUE_IN_MASQUE

    val isTwoHopProtocol: Boolean
        get() = this == GOOL || this == GOOL_CLASSIC || this == MASQUE_IN_MASQUE

    val usesStandaloneOverlay: Boolean
        get() = this == TOR_ONLY || this == PSIPHON_ONLY || this == GEPH_ONLY
}

object AetherProtocolSerializer : kotlinx.serialization.KSerializer<AetherProtocol> {
    override val descriptor = kotlinx.serialization.descriptors.PrimitiveSerialDescriptor("AetherProtocol", kotlinx.serialization.descriptors.PrimitiveKind.STRING)
    override fun serialize(encoder: kotlinx.serialization.encoding.Encoder, value: AetherProtocol) = encoder.encodeString(value.name)
    override fun deserialize(decoder: kotlinx.serialization.encoding.Decoder): AetherProtocol {
        val raw = decoder.decodeString()
        // Legacy aliases: WARP -> WIREGUARD, case-insensitive fallback
        return when (raw.uppercase()) {
            "WARP", "WIREGUARD", "WIREGUARD_WARP" -> AetherProtocol.WIREGUARD
            "MASQUE_H3", "MASQUE-H3", "MASQUEH3" -> AetherProtocol.MASQUE_H3
            "MASQUE_H2", "MASQUE-H2", "MASQUEH2" -> AetherProtocol.MASQUE_H2
            "GOOL" -> AetherProtocol.GOOL
            "GOOL_CLASSIC", "GOOL-CLASSIC", "WIW" -> AetherProtocol.GOOL_CLASSIC
            "MASQUE_IN_MASQUE", "MIM" -> AetherProtocol.MASQUE_IN_MASQUE
            "TOR_ONLY", "TOR" -> AetherProtocol.TOR_ONLY
            "PSIPHON_ONLY", "PSIPHON" -> AetherProtocol.PSIPHON_ONLY
            "GEPH_ONLY", "GEPH", "GEPH5" -> AetherProtocol.GEPH_ONLY
            else -> try { AetherProtocol.valueOf(raw) } catch (_: Exception) { AetherProtocol.WIREGUARD }
        }
    }
}

object ArenaEndpointUtils {
    /** Official Cloudflare MASQUE UDP/TCP ports (from `aether::prober::MASQUE_PORTS` + HTTPS alt ports) */
    val MASQUE_KNOWN_PORTS: Set<Int> = setOf(
        443, 500, 1701, 4500, 4443, 8443, 8095, 2053, 2083, 2087, 2096
    )

    fun extractPort(endpoint: String): Int? {
        val text = endpoint.trim()
        if (text.isEmpty()) return null
        val portPart = if (text.startsWith("[")) {
            text.substringAfter("]:", "")
        } else {
            val lastColon = text.lastIndexOf(':')
            if (lastColon <= 0 || text.indexOf(':') != lastColon) "" else text.substring(lastColon + 1)
        }
        return portPart.toIntOrNull()?.takeIf { it in 1..65535 }
    }

    /**
     * Returns true when [endpoint] carries a port used exclusively by Cloudflare WireGuard
     * (e.g. `890`, `859`, `2408`, `946`, `854`) and never by Cloudflare MASQUE.
     */
    fun isWireGuardOnlyEndpoint(endpoint: String): Boolean {
        val port = extractPort(endpoint) ?: return false
        return port !in MASQUE_KNOWN_PORTS
    }
}

@Serializable
enum class TorChainMode {
    OFF,
    CHAIN_INSIDE_TUNNEL,
    REVERSE_OUTSIDE_TUNNEL
}

@Serializable
enum class PsiphonChainMode {
    OFF,
    CHAIN_INSIDE_TUNNEL,
    REVERSE_OUTSIDE_TUNNEL
}

@Serializable
enum class GephChainMode {
    OFF,
    CHAIN_INSIDE_TUNNEL,
    REVERSE_OUTSIDE_TUNNEL
}

@Serializable
enum class ScanMode(val flagValue: String) {
    TURBO("turbo"),
    BALANCED("balanced"),
    THOROUGH("thorough"),
    VERIFIED("verified"),
    IRONCLAD("ironclad")
}

@Serializable
enum class IpStackMode(val cliFlag: String) {
    AUTO("-4"),
    IPV4("-4"),
    IPV6("-6"),
    DUAL("--dual")
}

@Serializable
enum class AutoSenseToggleMode {
    AUTO,
    FORCE_ON,
    FORCE_OFF
}

@Serializable
enum class GlobalIpFamilyPolicy {
    AUTO_SENSE,
    IPV4_STRICT,
    IPV6_PREFER,
    DUAL_HAPPY_EYEBALLS
}

@Serializable
enum class SenseIpVerdict {
    IPV4_ONLY,
    DUAL_PREFER_V4,
    DUAL_PREFER_V6,
    IPV6_ONLY,
    OFFLINE
}

@Serializable
enum class SenseQuicVerdict {
    QUIC_OPEN,
    QUIC_BLOCKED_STEER_TCP
}

@Serializable
enum class SenseRouterVerdict {
    CPE_GUARD_ON,
    DIRECT_LINK
}

@Serializable
enum class SenseCarrierVerdict {
    UDP_HEALTHY,
    STEER_TCP,
    UNKNOWN
}

@Serializable
data class NetworkSenseSnapshot(
    val networkHash: String = "",
    val networkLabel: String = "",
    val isWifi: Boolean = false,
    val isHotspotLikely: Boolean = false,
    val ipv4Reachable: Boolean = true,
    val ipv4RttMs: Long = 0L,
    val ipv6KernelRoutePresent: Boolean = false,
    val ipv6WireReachable: Boolean = false,
    val ipv6RttMs: Long = 0L,
    val ipv6PhantomDetected: Boolean = false,
    val runtimeDowngradedIpv6: Boolean = false,
    val quicUdp443Open: Boolean = false,
    val quicRttMs: Long = 0L,
    val physicalLinkMtu: Int = 0,
    val recommendedTunMtu: Int = 1280,
    val gatewayRttMs: Long = 0L,
    val gatewayIpv4: String = "",
    val ipVerdict: SenseIpVerdict = SenseIpVerdict.IPV4_ONLY,
    val quicVerdict: SenseQuicVerdict = SenseQuicVerdict.QUIC_BLOCKED_STEER_TCP,
    val routerVerdict: SenseRouterVerdict = SenseRouterVerdict.DIRECT_LINK,
    val carrierVerdict: SenseCarrierVerdict = SenseCarrierVerdict.UNKNOWN,
    val elapsedMs: Long = 0L,
    val sensedAtEpochMs: Long = 0L
) {
    fun shortBadge(lang: AppLanguage): String {
        val isFa = lang == AppLanguage.PERSIAN
        val linkPrefix = if (isHotspotLikely) {
            if (isFa) "هات‌اسپات • " else "Hotspot • "
        } else {
            ""
        }
        val ipPart = when {
            ipVerdict == SenseIpVerdict.OFFLINE -> if (quicUdp443Open) {
                if (isFa) "آزمون TLS ناموفق" else "TLS probes failed"
            } else if (isFa) "آزمون شبکه ناموفق" else "Probes failed"
            ipv6PhantomDetected -> if (isFa) "IPv4 (ضد IPv6 شبحی)" else "IPv4 (Phantom-V6 Guard)"
            runtimeDowngradedIpv6 -> "IPv4-Fallback"
            ipVerdict == SenseIpVerdict.IPV6_ONLY -> "IPv6-Only ✓"
            ipVerdict == SenseIpVerdict.DUAL_PREFER_V6 -> "IPv6 ✓"
            ipv6WireReachable && ipv4Reachable -> "Dual (V4⚡)"
            else -> "IPv4"
        }
        val quicPart = when {
            quicUdp443Open -> "QUIC"
            ipVerdict == SenseIpVerdict.OFFLINE -> if (isFa) "QUIC نامشخص" else "QUIC?"
            else -> "TCP"
        }
        return "$linkPrefix$ipPart • $quicPart • MTU $recommendedTunMtu"
    }

    fun detailedSummary(lang: AppLanguage): String {
        val isFa = lang == AppLanguage.PERSIAN
        val linkTag = if (isHotspotLikely) {
            if (isFa) "هات‌اسپات موبایل • " else "Mobile Hotspot • "
        } else {
            ""
        }
        val ipDesc = when {
            ipVerdict == SenseIpVerdict.OFFLINE ->
                if (quicUdp443Open) {
                    if (isFa) "هدف‌های TLS پاسخ ندادند؛ QUIC پاسخ داد" else "TLS probe targets did not respond; QUIC responded"
                } else if (isFa) "هدف‌های آزمون شبکه پاسخ ندادند؛ وضعیت اینترنت قطعی نیست" else "Network probe targets did not respond; overall connectivity is unknown"
            ipv6PhantomDetected ->
                if (isFa) "فقط IPv4 (سیاه‌چاله IPv6 مودم مهار شد)" else "IPv4-Only (Phantom Router IPv6 blocked)"
            runtimeDowngradedIpv6 ->
                if (isFa) "تغییر خودکار به IPv4 پس از خطای هندشیک IPv6" else "Auto-downgraded to IPv4 after IPv6 failure"
            ipVerdict == SenseIpVerdict.DUAL_PREFER_V6 ->
                if (isFa) "دوگانه سالم (اولویت IPv6 ${ipv6RttMs}ms)" else "Dual-Stack (Prefer IPv6 ${ipv6RttMs}ms)"
            ipVerdict == SenseIpVerdict.IPV6_ONLY ->
                if (isFa) "خط خالص IPv6 (${ipv6RttMs}ms)" else "IPv6-Only Wire (${ipv6RttMs}ms)"
            ipv6WireReachable && ipv4Reachable ->
                if (isFa) "دوگانه (IPv4 سریع‌تر ${ipv4RttMs}ms / V6 ${ipv6RttMs}ms)" else "Dual-Stack (IPv4 Faster ${ipv4RttMs}ms / V6 ${ipv6RttMs}ms)"
            else ->
                if (isFa) "خط استاندارد IPv4 (${ipv4RttMs}ms)" else "IPv4 Wire (${ipv4RttMs}ms)"
        }
        val quicDesc = when {
            quicUdp443Open -> if (isFa) "QUIC باز" else "QUIC Open"
            ipVerdict == SenseIpVerdict.OFFLINE -> if (isFa) "وضعیت QUIC نامشخص" else "QUIC unknown"
            else -> if (isFa) "هدایت به TCP" else "Steer TCP"
        }
        return "$linkTag$ipDesc • $quicDesc • MTU $recommendedTunMtu"
    }
}

@Serializable
enum class NoizeProfile(val cliValue: String?) {
    AUTO(null),
    OFF("off"),
    LIGHT("light"),
    FIREWALL("firewall"),
    BALANCED("balanced"),
    GFW("gfw"),
    AGGRESSIVE("aggressive")
}

@Serializable
enum class EchMode {
    OFF,
    AUTO,
    CUSTOM_BASE64
}

@Serializable
enum class TlsFingerprintPreset {
    CHROME_DEFAULT,
    FIREFOX_LIKE,
    POST_QUANTUM,
    CUSTOM
}

@Serializable
enum class TorBridgeMode {
    AUTO,
    FORCED_BRIDGES,
    DISABLED,
    MANUAL
}

@Serializable
enum class ZeroTrustAuthMode {
    TOKEN,
    SERVICE_TOKEN
}

@Serializable
enum class VpnRunMode {
    TUN_VPN,
    PROXY_ONLY
}

@Serializable
enum class CoreEngineMode {
    AETHER_TUNNEL,
    SHROUDLY_DIRECT,
    VLESS_ENGINE
}

@Serializable
enum class ShroudlyStrategyPreset(val spec: String, val autoProbe: Boolean, val badge: String) {
    AUTO("tlsrec(midsld),httpcase,domcase,rmspace,split(midsld)", true, "Auto DPI"),
    MULTI_TLSREC("tlsrec(sni+1),tlsrec(midsld),tlsrec(sni_end-1),split(2)", false, "Multi-TLSRec"),
    DISOOB_TLSREC("disoob(midsld),tlsrec(sni+1)", false, "DisOOB+TLSRec"),
    FAKE_TLSREC("tlsrec(sni),fake(sni_end,ttl=5)", false, "Fake SNI+TLSRec"),
    FAKE_SPLIT("fake(-1,ttl=5),split(sni+1)", false, "Fake SNI Split"),
    TLSMINOR_SLICER("tlsminor(3),split(sni:4:3)", false, "TLS 3.3 Slicer"),
    TLSREC_MIDSLD("tlsrec(midsld),httpcase,domcase,rmspace,split(midsld)", false, "TLSRec SLD"),
    TLSREC_SNI_END("tlsrec(sni_end-1)", false, "TLSRec End"),
    DISORDER_TLSREC("disorder(midsld),tlsrec(sni_end-1)", false, "Disorder+TLSRec"),
    OOB_TLSREC("oob(midsld),tlsrec(sni+1)", false, "OOB+TLSRec"),
    OOB_SNI("oob(midsld)", false, "OOB SLD"),
    OOB_MCI("merge(30),multioob(75,75,2)", false, "OOB MCI"),
    MULTISPLIT_MIDSLD("split(1),split(midsld),split(sni_end-1)", false, "MultiSplit SLD"),
    SPLIT_SNI("split(sni)", false, "split(sni)"),
    DISORDER_SNI("disorder(sni)", false, "disorder(sni)"),
    SPLIT_SNI_MID("split(sni_mid)", false, "split(sni_mid)"),
    DOUBLE_SPLIT("split(1),split(sni)", false, "double-split"),
    SPLIT_2("split(2)", false, "split(2)"),
    DNS_ONLY("none", false, "DoH Only"),
    HSHDR_TLSVER2("tlsrec(hshdr),tlsver2(3),tlsrec(midsld)", false, "HsHdr+Ver2"),
    MULTIOOB_MERGE("merge(30),multioob(midsld,75,2)", false, "MultiOOB+Merge"),
    MSS_HSHDR("mss(88),tlsrec(hshdr),tlsver2(2),split(midsld)", false, "MSS88+HsHdr"),
    ECH_MULTIOOB("merge(30),multioob(ech,75,2),split(alpn)", false, "ECH MultiOOB");

    val isEchAnchored: Boolean
        get() = this == ECH_MULTIOOB || spec.contains("(ech")

    companion object {
        /** Only byte-for-byte equivalent DSL presets may be offered for manual apply.
         * Historical approximate aliases below are display compatibility, not scan evidence. */
        fun fromMeasuredC11Name(name: String): ShroudlyStrategyPreset? = when (name.trim().lowercase()) {
            "tlsrec-midsld" -> TLSREC_MIDSLD
            "multi-tlsrec" -> MULTI_TLSREC
            "disoob-tlsrec" -> DISOOB_TLSREC
            "tlsminor-slicer" -> TLSMINOR_SLICER
            "tlsrec-sni-end" -> TLSREC_SNI_END
            "disorder-tlsrec" -> DISORDER_TLSREC
            "fake-tlsrec" -> FAKE_TLSREC
            "fake-split" -> FAKE_SPLIT
            "oob-tlsrec" -> OOB_TLSREC
            "oob-sni" -> OOB_SNI
            "oob-mci" -> OOB_MCI
            "split-sni-mid" -> SPLIT_SNI_MID
            "split2" -> SPLIT_2
            "multisplit" -> MULTISPLIT_MIDSLD
            "hshdr-tlsver2" -> HSHDR_TLSVER2
            "multioob-merge" -> MULTIOOB_MERGE
            "mss-hshdr" -> MSS_HSHDR
            "ech-multioob" -> ECH_MULTIOOB
            "none" -> DNS_ONLY
            else -> null
        }

        fun fromC11Name(name: String): ShroudlyStrategyPreset = when (name.trim().lowercase()) {
            "multi-tlsrec", "multisplit-tlsrec" -> MULTI_TLSREC
            "disoob-tlsrec", "disoob-sni" -> DISOOB_TLSREC
            "fake-tlsrec" -> FAKE_TLSREC
            "fake-split", "fake-decoy" -> FAKE_SPLIT
            "tlsminor-slicer" -> TLSMINOR_SLICER
            "hshdr-tlsver2" -> HSHDR_TLSVER2
            "multioob-merge" -> MULTIOOB_MERGE
            "oob-mci" -> OOB_MCI
            "oob-sni" -> OOB_SNI
            "mss-hshdr" -> MSS_HSHDR
            "ech-multioob" -> ECH_MULTIOOB
            "tlsrec-midsld", "split-tlsrec", "tlsrec-sni-mid", "tlsrec-sni" -> TLSREC_MIDSLD
            "tlsrec-sni-end", "split-sni-end" -> TLSREC_SNI_END
            "disorder-tlsrec", "split-disorder-tlsrec", "disorder-midsld", "multidisorder" -> DISORDER_TLSREC
            "oob-tlsrec" -> OOB_TLSREC
            "multisplit", "split-midsld" -> MULTISPLIT_MIDSLD
            "split-sni" -> SPLIT_SNI
            "disorder-sni", "split-disorder", "disorder-sni-mid", "disorder2" -> DISORDER_SNI
            "split-sni-mid" -> SPLIT_SNI_MID
            "split2" -> SPLIT_2
            "none" -> DNS_ONLY
            else -> AUTO
        }
    }
}

/** Native preset catalog for explicit custom-DSL selection. Names are not Android enum aliases.
 * Kept in sync with strategy.c by ShroudlySuiteTest; selection disables auto probing. */
object ShroudlyNativePresets {
    data class NativePreset(val name: String, val spec: String)
    val entries: List<NativePreset> = listOf(
        NativePreset("tlsrec-midsld", "tlsrec(midsld),httpcase,domcase,rmspace,split(midsld)"),
        NativePreset("multi-tlsrec", "tlsrec(sni+1),tlsrec(midsld),tlsrec(sni_end-1),split(2)"),
        NativePreset("disoob-tlsrec", "disoob(midsld),tlsrec(sni+1)"),
        NativePreset("tlsminor-slicer", "tlsminor(3),split(sni:4:3)"),
        NativePreset("tlsrec-sni-end", "tlsrec(sni_end-1)"),
        NativePreset("split-tlsrec", "split(1),tlsrec(midsld)"),
        NativePreset("disorder-tlsrec", "disorder(midsld),tlsrec(sni_end-1)"),
        NativePreset("fake-tlsrec", "tlsrec(sni),fake(sni_end,ttl=5)"),
        NativePreset("fake-split", "fake(-1,ttl=5),split(sni+1)"),
        NativePreset("split-disorder-tlsrec", "split(1),disorder(midsld),tlsrec(sni+1)"),
        NativePreset("tlsrec-sni-mid", "tlsrec(sni_mid)"),
        NativePreset("tlsrec-sni", "tlsrec(sni+1)"),
        NativePreset("multisplit-tlsrec", "split(1),split(midsld),tlsrec(sni+1),tlsrec(endsld)"),
        NativePreset("oob-tlsrec", "oob(midsld),tlsrec(sni+1)"),
        NativePreset("split-midsld", "httpcase,domcase,rmspace,split(1),split(midsld)"),
        NativePreset("disorder-midsld", "httpcase,domcase,rmspace,disorder(midsld)"),
        NativePreset("split-sni", "httpcase,split(sni)"),
        NativePreset("disorder-sni", "httpcase,disorder(sni)"),
        NativePreset("oob-sni", "oob(midsld)"),
        NativePreset("disoob-sni", "disoob(midsld)"),
        NativePreset("split-sni-mid", "split(sni_mid)"),
        NativePreset("disorder-sni-mid", "disorder(sni_mid)"),
        NativePreset("split-disorder", "split(1),disorder(sni)"),
        NativePreset("split2", "split(2)"),
        NativePreset("disorder2", "disorder(2)"),
        NativePreset("split-sni-end", "split(sni_end-1)"),
        NativePreset("multisplit", "split(1),split(midsld),split(sni_end-1)"),
        NativePreset("multidisorder", "disorder(1),disorder(midsld),disorder(sni_end-1)"),
        NativePreset("ech-tlsrec", "tlsrec(ech),split(alpn)"),
        NativePreset("ech-split", "split(ech),split(alpn)"),
        NativePreset("alpn-tlsrec", "tlsrec(alpn+2)"),
        NativePreset("ech-disorder", "disorder(ech),tlsrec(alpn)"),
        NativePreset("hshdr-tlsver2", "tlsrec(hshdr),tlsver2(3),tlsrec(midsld)"),
        NativePreset("multioob-merge", "merge(30),multioob(midsld,75,2)"),
        NativePreset("mss-hshdr", "mss(88),tlsrec(hshdr),tlsver2(2),split(midsld)"),
        NativePreset("ech-multioob", "merge(30),multioob(ech,75,2),split(alpn)"),
        NativePreset("oob-mci", "merge(30),multioob(75,75,2)"),
    )

    /**
     * BUG-2026-142: the honest display label for a strategy that was applied from a measurement.
     *
     * The stored `shroudlyStrategy` is an approximate alias for a native name that has no exact
     * enum member (19 of 37 today), so its `badge` can name a different preset than the DSL the
     * engine actually runs. The exact DSL is already stored beside it, so the label can be
     * recovered from that instead of from the alias.
     */
    fun badgeFor(settingsSpec: String, fallbackBadge: String): String {
        val spec = settingsSpec.trim()
        if (spec.isEmpty()) return fallbackBadge
        return entries.firstOrNull { it.spec == spec }?.name ?: fallbackBadge
    }
}

@Serializable
enum class ShroudlyBlockCheckPack(
    val labelEn: String,
    val labelFa: String,
    val hostsCsv: String
) {
    GENERAL(
        labelEn = "General Mix",
        labelFa = "ترکیب عمومی",
        hostsCsv = "www.youtube.com,discord.com,www.cloudflare.com,x.com,www.wikipedia.org"
    ),
    YOUTUBE(
        labelEn = "YouTube & Video",
        labelFa = "یوتیوب و ویدیو",
        hostsCsv = "www.youtube.com,i.ytimg.com,yt3.ggpht.com,jnn-pa.googleapis.com,www.google.com"
    ),
    DISCORD(
        labelEn = "Discord & Voice",
        labelFa = "دیسکورد و ویس",
        hostsCsv = "discord.com,gateway.discord.gg,cdn.discordapp.com,status.discord.com,media.discordapp.net"
    ),
    CLOUDFLARE(
        labelEn = "Cloudflare CDN",
        labelFa = "کلودفلر CDN",
        hostsCsv = "www.cloudflare.com,cdnjs.cloudflare.com,speed.cloudflare.com,1.1.1.1"
    ),
    SOCIAL(
        labelEn = "Social & Web",
        labelFa = "شبکه‌های اجتماعی",
        hostsCsv = "x.com,abs.twimg.com,www.instagram.com,web.telegram.org,www.reddit.com"
    )
}

@Serializable
enum class ShroudlyDnsMode {
    MULTI_RACE_DOH,
    CUSTOM_DOH,
    CUSTOM_DOT,
    CUSTOM_TCP,
    CUSTOM_UDP
}

/**
 * Phase 2 (`SH-02`): Modular exit chaining for Shroudly's C11 Anti-DPI engine.
 * - [DIRECT]: Serverless native-ping anti-DPI (keeps local IP).
 * - [WARP]: Shroudly C11 Anti-DPI front-end -> Cloudflare WARP/MASQUE (adaptive H2 TLS/TCP -> Gool H2 -> H3).
 * - [PSIPHON]: Shroudly C11 Anti-DPI front-end -> Psiphon (`libpsiphon.so`) exit IP overlay.
 * - [TOR]: Shroudly C11 Anti-DPI front-end -> Tor (`liblyrebird.so` + `arti`) exit IP overlay.
 * - [ACTIVE_AETHER_PROFILE]: Shroudly C11 Anti-DPI front-end -> currently selected Aether profile.
 */
@Serializable
enum class ShroudlyChainMode(val shortBadge: String) {
    DIRECT("Direct"),
    HYBRID_SMART("Hybrid Smart"),
    VLESS_WS("+ VLESS WS"),
    WARP("+ WARP"),
    GEPH("+ Geph5"),
    PSIPHON("+ Psiphon"),
    TOR("+ Tor"),
    ACTIVE_AETHER_PROFILE("+ Profile");

    val changesExitIp: Boolean
        get() = this != DIRECT && this != HYBRID_SMART
}

/**
 * Foreign-IP helper engine used ONLY when the user selects `ShroudlyChainMode.HYBRID_SMART`.
 * Runs on a local loopback SOCKS5h port so sanctioned/geo-blocked domains (`openai.com`,
 * `claude.ai`, `gemini.google.com`, Telegram DC CIDRs, etc.) exit through a foreign IP
 * while 95% of traffic (YouTube, Instagram, WhatsApp, web) stays direct at full ISP speed.
 */
@Serializable
enum class ShroudlyDetourHelper {
    WARP_AUTO,
    GEPH_AUTO,
    VLESS_ACTIVE
}

/**
 * Live per-domain telemetry & routing rule row emitted by Shroudly C11 `conns.c` (`CONNS`).
 */
@Serializable
data class ShroudlyDomainConnRow(
    val host: String,
    val route: String = "direct",
    val tech: String = "",
    val port: Int = 443,
    val active: Int = 0,
    val conns: Long = 0L,
    val upBytes: Long = 0L,
    val downBytes: Long = 0L,
    val ageMs: Long = 0L,
    val blocked: Boolean = false,
    val detour: Boolean = false,
    val only: Boolean = false,
    val error: String = ""
)

@Serializable
enum class VlessConnectionMode(
    val shortBadge: String,
    val usesShroudly: Boolean,
    val usesAether: Boolean,
    val aetherIsExit: Boolean
) {
    /** 1-Hop Direct: App -> VLESS + WS (pure direct socket with clean DNS & protect(), zero Shroudly, zero Aether). */
    DIRECT("VLESS Direct", usesShroudly = false, usesAether = false, aetherIsExit = false),

    /** 2-Hop Tunnel: App -> Aether Core -> VLESS + WS (native UDP/TCP Aether bypasses DPI, exits via VLESS IP). */
    AETHER_TO_VLESS("Aether → VLESS", usesShroudly = false, usesAether = true, aetherIsExit = false),

    /** 2-Hop Double-VPN: App -> VLESS + WS -> Aether Core (direct VLESS carrier, exits via Aether/WARP IP). */
    VLESS_TO_AETHER("VLESS → Aether", usesShroudly = false, usesAether = true, aetherIsExit = true),

    /** 2-Hop Anti-DPI: App -> Shroudly C11 -> VLESS + WS (Shroudly Fake-SNI/TLSRec in front of VLESS). */
    SHROUDLY_TO_VLESS("Shroudly → VLESS", usesShroudly = true, usesAether = false, aetherIsExit = false),

    /** 3-Hop Full Armor: App -> Shroudly C11 -> Aether Core -> VLESS + WS. */
    SHROUDLY_AETHER_VLESS("Shroudly → Aether → VLESS", usesShroudly = true, usesAether = true, aetherIsExit = false),

    /** 3-Hop Double-VPN Armor: App -> Shroudly C11 -> VLESS + WS -> Aether Core. */
    SHROUDLY_VLESS_AETHER("Shroudly → VLESS → Aether", usesShroudly = true, usesAether = true, aetherIsExit = true);

    /**
     * True when at least one tunnel layer (`Shroudly C11` and/or `Aether Core`) is established
     * BEFORE VLESS dials (`AETHER_TO_VLESS`, `SHROUDLY_TO_VLESS`, `SHROUDLY_AETHER_VLESS`,
     * `SHROUDLY_VLESS_AETHER`), so the Clean IP scanner runs *through* that live pre-VLESS tunnel.
     * False for `DIRECT` and `VLESS_TO_AETHER`, where VLESS dials directly on the ISP link and the
     * Clean IP scanner runs *before* connecting.
     */
    val hasPreVlessTunnel: Boolean
        get() = usesShroudly || (usesAether && !aetherIsExit)
}

@Serializable
enum class VlessCleanScanPolicy {
    /** Verifies fresh cache and profile destinations first; scans IP pools only if neither is healthy. */
    SMART_AUTO,

    /** Always runs a fresh Clean IP scan on every connect (pre-connect for Direct, post-hop for Tunnel). */
    ALWAYS_FRESH,

    /** Only scans when the user explicitly taps the Clean IP Scanner button. */
    MANUAL_ONLY
}

@Serializable
enum class VlessCleanPoolScope {
    /** Cloudflare + Fastly + GCore + CloudFront curated Anycast subnets + multi-port sweep + custom IPs. */
    MULTI_CDN_PRO,

    /** Focused high-speed Cloudflare Anycast subnets + custom IPs. */
    CLOUDFLARE_FAST
}

@Serializable
data class VlessCleanIpHit(
    val endpoint: String,
    val host: String,
    val port: Int,
    val providerTag: String = "Cloudflare",
    val tcpTlsMs: Long = 0L,
    val vlessRttMs: Long = 0L,
    val jitterMs: Long = 0L,
    val scoreMs: Long = 0L,
    val viaTunnel: Boolean = false
)

@Serializable
data class VlessFeedPoolEntry(
    val ip: String,
    val port: Int,
    val speedMbps: Double = 0.0,
    val country: String = "",
    val colo: String = "",
    val tlsMs: Double = 0.0
)

@Serializable
data class VlessCleanPoolCache(
    val sourceUrl: String = "",
    val totalSourceCount: Int = 0,
    val updatedAtEpochMs: Long = 0L,
    val entries: List<VlessFeedPoolEntry> = emptyList()
)

@Serializable
data class VlessCleanScanState(
    val running: Boolean = false,
    val completed: Boolean = false,
    val deepMode: Boolean = false,
    val viaTunnel: Boolean = false,
    val routeLabel: String = "",
    val scannedCount: Int = 0,
    val totalCount: Int = 0,
    val passedCount: Int = 0,
    val bestEndpoint: String = "",
    val bestRttMs: Long = 0L,
    val hits: List<VlessCleanIpHit> = emptyList(),
    val appliedAutomatically: Boolean = false,
    val usedInternalFallback: Boolean = false,
    val syncedPoolCount: Int = 0,
    val error: String = ""
)

@Serializable
data class SavedVlessProfile(
    val id: String,
    val name: String,
    val uri: String,
    val cleanEndpoint: String = "",
    val tunnelCleanEndpoint: String = "",
    val lastDirectRttMs: Long = 0L,
    val lastTunnelRttMs: Long = 0L,
    val lastDirectScanEpochMs: Long = 0L,
    val lastTunnelScanEpochMs: Long = 0L
)

/** Identity of the profile/config/route that owned a Clean-IP scan when it started. */
data class VlessScanBinding(
    val profileId: String,
    val uri: String,
    val connectionMode: VlessConnectionMode
)

@Serializable
enum class VlessChainTopology {
    /** 2-Layer: App -> Shroudly C11 Anti-DPI -> VLESS + WS (lowest latency, VLESS exit IP). */
    SHROUDLY_TO_VLESS,

    /** 3-Layer: App -> Shroudly C11 -> Aether Tunnel -> VLESS + WS (bypasses IP-blocked VLESS servers, VLESS exit IP). */
    SHROUDLY_AETHER_VLESS,

    /** 3-Layer: App -> Shroudly C11 -> VLESS + WS -> Aether Tunnel (double-VPN privacy + full UDP/WARP exit over VLESS). */
    SHROUDLY_VLESS_AETHER
}

@Serializable
enum class VlessAetherHop {
    WARP_AUTO,
    GEPH_AUTO,
    ACTIVE_PROFILE
}

/**
 * Smart recovery target when `Shroudly Direct` detects an IP-blocked / stateful-DPI service.
 */
@Serializable
enum class ShroudlyFallbackAction {
    CHAIN_WARP,
    CHAIN_GEPH,
    CHAIN_PSIPHON,
    CHAIN_TOR,
    SWITCH_TO_AETHER;

    fun targetChainModeOrNull(): ShroudlyChainMode? = when (this) {
        CHAIN_WARP -> ShroudlyChainMode.WARP
        CHAIN_GEPH -> ShroudlyChainMode.GEPH
        CHAIN_PSIPHON -> ShroudlyChainMode.PSIPHON
        CHAIN_TOR -> ShroudlyChainMode.TOR
        SWITCH_TO_AETHER -> null
    }
}

@Serializable
enum class SplitTunnelMode {
    ALL_APPS,
    BYPASS_SELECTED,
    ONLY_SELECTED
}

object IranSplitPreset {
    // بسته‌های ایرانی که ترافیک داخلی/نیم‌بها دارن — Direct بشن تا هزینه کم شه
    val bypassPackages: Set<String> = setOf(
        "com.bale", "ir.bale", // بله
        "ir.mci.ecareapp", // همراه من
        "cab.snapp.passenger", // اسنپ
        "com.tap30.passenger", // تپسی
        "ir.divar", // دیوار
        "com.torob", // ترب
        "com.digikala", // دیجی‌کالا
        "com.aparat", // آپارات
        "com.rubika", // روبیکا
        "ir.shad", // شاد
        "com.balad", // بلد
        "com.neshan.traffic.tehran", // نشان
        "com.sibche.asp", // سیبچه
        "ir.cafeBazaar", // کافه‌بازار
        "com.myket", // مایکت
    )
    val bypassDomainsHint: String = "snapp.ir, tap30.ir, divar.ir, torob.ir, digikala.ir, aparat.com, rubika.ir, shad.ir"
    // v2fly-derived: 162 non-.ir Iranian domains + 189 *.ir suffix already via bypassDomesticIr
    val bypassDomains: Set<String> get() = IranDirectData.directBypassDomains
}

@Serializable
enum class AppLanguage(val code: String, val isRtl: Boolean) {
    PERSIAN("fa", true),
    ENGLISH("en", false)
}

@Serializable
enum class ThemeMode {
    COSMIC_DARK,
    PURE_AMOLED,
    LIGHT
}

@Serializable
enum class AccentPalette {
    AETHER_CYAN,
    NEBULA_VIOLET,
    SOLAR_EMERALD,
    CRIMSON_NOVA,
    GOLD_HORIZON,
    DYNAMIC_SYSTEM
}

@Serializable
enum class OrbVisualStyle {
    ORBITAL_RINGS,
    PULSE_CORE,
    MINIMAL_RING
}

@Serializable
enum class TunnelPhase {
    DISCONNECTED,
    STARTING,
    REGISTERING,
    SCANNING,
    BOOTSTRAPPING_TOR,
    STARTING_PSIPHON,
    SOLVING_GEPH_POW,
    STARTING_GEPH,
    VERIFYING,
    CONNECTED,
    RECONNECTING,
    DISCONNECTING,
    ERROR;

    val isActiveOrTransitioning: Boolean
        get() = this != DISCONNECTED && this != ERROR

    /**
     * True strictly when a session is connected or actively establishing/reconnecting —
     * excludes [DISCONNECTING] so changing profiles or engine chips during teardown never
     * resurrects a dying session into [RECONNECTING].
     */
    val isConnectedOrConnecting: Boolean
        get() = this != DISCONNECTED && this != ERROR && this != DISCONNECTING

    val isConnectingPhase: Boolean
        get() = this in setOf(
            STARTING,
            REGISTERING,
            SCANNING,
            BOOTSTRAPPING_TOR,
            STARTING_PSIPHON,
            SOLVING_GEPH_POW,
            STARTING_GEPH,
            VERIFYING,
            RECONNECTING
        )
}

@Serializable
data class ArenaProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "MASQUE Turbo",
    val protocol: AetherProtocol = AetherProtocol.MASQUE_H3,
    val masqueUseH2ForMultiHop: Boolean = false,
    val quicV2Opener: Boolean = true,
    /**
     * v2.5.0 `--handshake-via <CC|url>`: make the HTTP/3 handshake through a helper abroad
     * (a two-letter region starts psiphon there; socks5:// or http:// uses that proxy), then the
     * connection migrates to this line at full speed. Blank = off (the upstream default).
     * Only meaningful on the H3 transports (masque/gool/mim); the builder never emits it for h2.
     */
    val h3HandshakeVia: String = "",

    // Discovery & Obfuscation
    val scanMode: ScanMode = ScanMode.BALANCED,
    val ipStack: IpStackMode = IpStackMode.IPV4,
    val noizeProfile: NoizeProfile = NoizeProfile.AUTO,
    val quickReconnect: Boolean = true,
    val skipDataCheck: Boolean = false,

    // ClientHello Fragmentation (MASQUE H2 + WARP API calls)
    val fragmentEnabled: Boolean = false,
    val fragmentSize: String = "8-16",
    val fragmentDelay: String = "2-10",

    // Custom Endpoints / Hops
    val customPeer: String = "",
    val lockPeerNoRescan: Boolean = false,
    val h2Peer: String = "",
    val wgPeer: String = "",
    val goolInnerPeer: String = "",
    val wiwOuterPeer: String = "",
    val wiwInnerPeer: String = "",
    val mimOuterPeer: String = "",
    val mimInnerPeer: String = "",
    val extraCliFlags: String = "",

    // Timeouts & WireGuard
    val startupSecs: Int = 30,
    val validateSecs: Int = 10,
    val reconnectSecs: Int = 2,
    val wgKeepaliveSecs: Int = 15,
    val noProfileRetry: Boolean = false,

    // TLS & ECH Lab
    val masqueSni: String = "",
    val tlsVerify: Boolean = false,
    val echMode: EchMode = EchMode.OFF,
    val echCustomBase64: String = "",
    val echDns: String = "",
    val echDomain: String = "",
    val tlsPreset: TlsFingerprintPreset = TlsFingerprintPreset.CHROME_DEFAULT,
    val tls13Ciphers: String = "",
    val tls12Ciphers: String = "",
    val tlsGroups: String = "",
    val tlsKeyShares: String = "",
    val tlsSigAlgs: String = "",
    val tlsCertCompression: String = "",
    val tlsAlps: String = "",
    val tlsTrustAnchors: String = "",
    val tlsServerPadding: String = "",
    val disableGrease: Boolean = false,
    val enableGreaseSigAlgs: Boolean = false,
    val enableEchGrease: Boolean = false,
    val disableOcspStapling: Boolean = false,
    val disableSct: Boolean = false,
    val disableSessionTicket: Boolean = false,
    val disableExtensionPermutation: Boolean = false,

    // Tor Overlay / Standalone
    val torChainMode: TorChainMode = TorChainMode.OFF,
    val torBridgeMode: TorBridgeMode = TorBridgeMode.AUTO,
    val torManualBridges: String = "",
    val torRelays: String = "auto",
    val torRelayPorts: String = "web",
    val torCountry: String = "",

    // Psiphon Overlay / Standalone
    val psiphonChainMode: PsiphonChainMode = PsiphonChainMode.OFF,
    val psiphonFrontingMode: String = "auto",
    val psiphonRegion: String = "",
    val psiphonCdnSets: String = "",
    val psiphonCdnIps: String = "",
    val psiphonCdnSni: String = "",

    // Geph5 Lifeline Overlay / Standalone (GP-03)
    val gephChainMode: GephChainMode = GephChainMode.OFF,
    val gephRegion: String = "",
    val gephPlusSecret: String = "",
    val gephDirectExit: String = "",
    val gephForceTcpBridges: Boolean = false,

    // Routing, Exit Filter & Upstream
    val exitLocSpec: String = "",
    val exitLocSecs: Int = 60,
    val routeDirect: String = "private",
    val routeBlock: String = "",
    val domesticIrDirect: Boolean = true,
    val blockAdsAndTrackers: Boolean = false,
    val routeSniff: Boolean = true,
    val routeSniffMs: Int = 150,
    val upstreamProxy: String = "",
    val useShroudlyFrontEnd: Boolean = false,
    val shroudlyProfileStrategy: ShroudlyStrategyPreset = ShroudlyStrategyPreset.AUTO,

    // WARP API & Zero Trust Organization
    val apiHost: String = "",
    val apiSni: String = "",
    val apiAddress: String = "",
    val autoReprovision: Boolean = true,
    val ztEnabled: Boolean = false,
    val ztTeamName: String = "",
    val ztAuthMode: ZeroTrustAuthMode = ZeroTrustAuthMode.TOKEN,
    val ztAccessToken: String = "",
    val ztClientId: String = "",
    val ztClientSecret: String = "",
    val ztEmail: String = "",
    val ztGateway: Boolean = false
) {
    fun isGephFreeTier(): Boolean =
        gephPlusSecret.isBlank() && gephDirectExit.isBlank()

    fun summaryBadge(): String {
        val cleanGephRegion = gephRegion.trim().uppercase()
        val base = when {
            protocol == AetherProtocol.GEPH_ONLY ->
                if (cleanGephRegion.isNotEmpty() && !cleanGephRegion.equals("AUTO", ignoreCase = true)) {
                    "Geph5($cleanGephRegion)"
                } else {
                    "Geph5"
                }
            usesWiwClassicEngine() -> AetherProtocol.GOOL_CLASSIC.badge
            protocol == AetherProtocol.GOOL && masqueUseH2ForMultiHop -> "Gool H2"
            protocol == AetherProtocol.MASQUE_IN_MASQUE && masqueUseH2ForMultiHop -> "MiM H2"
            else -> protocol.badge
        }
        val chain = when {
            protocol.usesStandaloneOverlay -> ""
            gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL ->
                if (cleanGephRegion.isNotEmpty() && !cleanGephRegion.equals("AUTO", ignoreCase = true)) {
                    " → Geph5($cleanGephRegion)"
                } else {
                    " → Geph5"
                }
            gephChainMode == GephChainMode.REVERSE_OUTSIDE_TUNNEL -> "Geph5 → "
            torChainMode == TorChainMode.CHAIN_INSIDE_TUNNEL -> " → Tor"
            torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL -> "Tor → "
            psiphonChainMode == PsiphonChainMode.CHAIN_INSIDE_TUNNEL ->
                if (psiphonRegion.isNotBlank()) " → Psiphon(${psiphonRegion.uppercase()})" else " → Psiphon"
            psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL -> "Psiphon → "
            else -> ""
        }
        val coreLabel = if (chain.endsWith("→ ")) "$chain$base" else "$base$chain"
        return if (useShroudlyFrontEnd) "Shroudly → $coreLabel" else coreLabel
    }

    /**
     * In `core/aether`, `--wiw-outer` / `--wiw-inner` runs WireGuard-in-WireGuard (`classic gool`),
     * whereas `WG over MASQUE` dials a MASQUE outer gateway (`443/8443/...`) + `--gool-peer` inner WG.
     * Automatically selects the WiW engine when `GOOL_CLASSIC` is chosen, when `--wiw-*` peers are set,
     * or when `GOOL`'s outer endpoint uses a WireGuard-only port (such as `:890`, `:859`, `:2408`).
     */
    fun usesWiwClassicEngine(): Boolean {
        if (protocol == AetherProtocol.GOOL_CLASSIC) return true
        if (protocol != AetherProtocol.GOOL || masqueUseH2ForMultiHop) return false
        if (wiwOuterPeer.isNotBlank() || wiwInnerPeer.isNotBlank()) return true
        val candidateOuter = customPeer.trim()
        return candidateOuter.isNotEmpty() && ArenaEndpointUtils.isWireGuardOnlyEndpoint(candidateOuter)
    }

    fun resolvedOuterHop(): String = when {
        protocol == AetherProtocol.MASQUE_IN_MASQUE -> mimOuterPeer.ifBlank { customPeer }.trim()
        usesWiwClassicEngine() -> wiwOuterPeer.ifBlank { customPeer }.trim()
        protocol == AetherProtocol.GOOL -> customPeer.ifBlank { wiwOuterPeer }.trim()
        customPeer.isNotBlank() -> customPeer.trim()
        protocol == AetherProtocol.WIREGUARD && wgPeer.isNotBlank() -> wgPeer.trim()
        protocol == AetherProtocol.MASQUE_H2 && h2Peer.isNotBlank() -> h2Peer.trim()
        else -> ""
    }

    fun resolvedInnerHop(): String = when {
        protocol == AetherProtocol.MASQUE_IN_MASQUE -> mimInnerPeer.trim()
        usesWiwClassicEngine() -> wiwInnerPeer.ifBlank { goolInnerPeer }.trim()
        protocol == AetherProtocol.GOOL -> goolInnerPeer.ifBlank { wiwInnerPeer }.trim()
        else -> ""
    }

    fun effectiveGateway(): String = resolvedOuterHop()

    fun effectiveGatewayDisplay(): String {
        if (!protocol.isTwoHopProtocol) return effectiveGateway()
        val outer = resolvedOuterHop()
        val inner = resolvedInnerHop()
        return when {
            outer.isNotEmpty() && inner.isNotEmpty() -> "$outer → $inner"
            outer.isNotEmpty() -> "$outer → auto"
            inner.isNotEmpty() -> "auto → $inner"
            else -> ""
        }
    }

    fun hasAnySavedGateway(): Boolean =
        resolvedOuterHop().isNotEmpty() || resolvedInnerHop().isNotEmpty()

    fun clearSavedGateways(): ArenaProfile = copy(
        customPeer = "",
        wgPeer = "",
        h2Peer = "",
        goolInnerPeer = "",
        wiwOuterPeer = "",
        wiwInnerPeer = "",
        mimOuterPeer = "",
        mimInnerPeer = ""
    )
}

@Serializable
data class GlobalSettings(
    val vpnMode: VpnRunMode = VpnRunMode.TUN_VPN,
    val socksPort: Int = 1819,
    val httpProxyEnabled: Boolean = true,
    val httpProxyPort: Int = 1820,
    val torBindPort: Int = 1822,
    val psiphonBindPort: Int = 1823,
    val gephBindPort: Int = 1824,
    val allowLanShare: Boolean = false,

    // TUN & DNS
    val tunMtu: Int = 1380,
    val enableIpv6Tun: Boolean = false,
    val fakeDnsEnabled: Boolean = true,
    val tunnelDns: String = "1.1.1.1,1.0.0.1",
    val optimizeStreamingQuality: Boolean = true,

    // Core Performance & Logging
    val perfProfile: String = "auto",
    val logLevel: String = "info",

    // Per-App Split Tunneling
    val splitTunnelMode: SplitTunnelMode = SplitTunnelMode.ALL_APPS,
    val selectedApps: Set<String> = emptySet(),
    val dataSaverEnabled: Boolean = false,

    // Automation & Phase 1–3 Anti-Censorship Intelligence & Leak Verification
    val autoConnectOnBoot: Boolean = false,
    val autoPilotEnabled: Boolean = true,
    val preConnectCensorshipProbe: Boolean = true,
    val perIspCacheEnabled: Boolean = true,
    val deadTunnelWatchdog: Boolean = true,
    val autoLeakTestOnConnect: Boolean = true,
    val wifiModemGuard: Boolean = true,

    // Smart Network Sense (`SNS-01..05`) — Flat fields for 3-way multi-process StoreMergePolicy
    val smartNetworkSenseEnabled: Boolean = true,
    val globalIpFamilyPolicy: GlobalIpFamilyPolicy = GlobalIpFamilyPolicy.AUTO_SENSE,
    val quicSensePolicy: AutoSenseToggleMode = AutoSenseToggleMode.AUTO,
    val mtuSensePolicy: AutoSenseToggleMode = AutoSenseToggleMode.AUTO,
    val routerSafeSensePolicy: AutoSenseToggleMode = AutoSenseToggleMode.AUTO,
    val carrierSensePolicy: AutoSenseToggleMode = AutoSenseToggleMode.AUTO,
    val shroudlyIpv4Pin: AutoSenseToggleMode = AutoSenseToggleMode.AUTO,
    val vlessIpv6Pin: AutoSenseToggleMode = AutoSenseToggleMode.AUTO,
    val tunIpv6Pin: AutoSenseToggleMode = AutoSenseToggleMode.AUTO,

    // Personalization & Widgets
    val language: AppLanguage = AppLanguage.PERSIAN,
    val languageInitialized: Boolean = false,
    /** One-time welcome sheet (language + how-it-works); flipped by the onboarding flow. */
    val onboardingDone: Boolean = false,
    val themeMode: ThemeMode = ThemeMode.COSMIC_DARK,
    val accentPalette: AccentPalette = AccentPalette.AETHER_CYAN,
    val orbStyle: OrbVisualStyle = OrbVisualStyle.ORBITAL_RINGS,
    val hapticsEnabled: Boolean = true,
    val widgetOpacityPercent: Int = 92,
    val widgetShowIpAndCountry: Boolean = true,
    val widgetProfileOverrides: Map<Int, String> = emptyMap(),

    // Optional GitHub owner/repo override for In-App Release Update Checker
    val updateRepoSlug: String = "",

    // Wave 1: Hide advanced knobs behind Developer Options
    val developerOptionsEnabled: Boolean = false,
    // Wave 3: opt-in anonymous health telemetry (keepalive/400/TURBO counts) — off by default
    val healthTelemetryEnabled: Boolean = false,

    // Dual-Engine Architecture: Aether Relay Tunnel vs Shroudly Serverless / Chained Anti-DPI
    val engineMode: CoreEngineMode = CoreEngineMode.AETHER_TUNNEL,
    val shroudlyStrategy: ShroudlyStrategyPreset = ShroudlyStrategyPreset.AUTO,
    val shroudlyCustomStrategySpec: String = "",
    val shroudlyChainMode: ShroudlyChainMode = ShroudlyChainMode.DIRECT,
    val shroudlyChainGephRegion: String = "",
    val shroudlyChainPsiphonRegion: String = "",
    val shroudlyChainTorBridgeMode: TorBridgeMode = TorBridgeMode.AUTO,
    val shroudlyFallbackAction: ShroudlyFallbackAction = ShroudlyFallbackAction.CHAIN_WARP,
    val shroudlyDropQuic: Boolean = true,
    val shroudlySmartQuic: Boolean = true,
    val shroudlyUdpDesync: Boolean = true,
    val shroudlyUdpFakeTtl: Int = 3,
    val shroudlyUdpFakeRepeats: Int = 2,
    val shroudlyFakeSni: String = "www.wikipedia.org",
    val shroudlyFakeTtl: Int = 5,
    val shroudlyBlockCheckPack: ShroudlyBlockCheckPack = ShroudlyBlockCheckPack.GENERAL,
    val shroudlyBypassDomesticIr: Boolean = true,
    val shroudlyDirectDomains: String = "",
    val shroudlyIpv4Only: Boolean = false,
    val shroudlyPreferIpv6: Boolean = false,
    val shroudlyDetectIpBlocks: Boolean = true,
    val shroudlyAutoFallbackToAether: Boolean = false,
    val shroudlyDnsMode: ShroudlyDnsMode = ShroudlyDnsMode.MULTI_RACE_DOH,
    val shroudlyCustomDnsServer: String = "",
    val shroudlyDnsStrict: Boolean = false,
    val shroudlyAdBlockEnabled: Boolean = false,
    val shroudlyAdBlockAllowlist: String = "",
    // LN-17 + LN-02: User-selectable Hybrid Smart Detour, Live Domain Rules & ONLY-MODE
    val shroudlyDetourHelper: ShroudlyDetourHelper = ShroudlyDetourHelper.WARP_AUTO,
    val shroudlyUseDefaultSanctionedList: Boolean = true,
    val shroudlyDetourBlackhole: Boolean = true,
    /**
     * Report a request the server never answers as cut after 2 s instead of the
     * engine's 10 s default (`--cut-noreply-ms 2000`). It is the value a live
     * reference configuration of the same decision uses, and it lets the ladder
     * move on sooner on a network whose filters swallow a SYN and reset it later.
     * Off by default: shortening the window can also abandon a connection that is
     * merely slow, so it stays a choice until a device run says which is right here.
     */
    val shroudlyFastCutNoreply: Boolean = false,
    val shroudlyDetourDomains: String = "",
    val shroudlyUndetourDomains: String = "",
    val shroudlyBlockedDomains: String = "",
    val shroudlyOnlyModeEnabled: Boolean = false,
    val shroudlyOnlyDomains: String = "",

    // Standalone Native VLESS + WebSocket Engine & Topologies (`arena-vless-lab`)
    val vlessConnectionMode: VlessConnectionMode = VlessConnectionMode.DIRECT,
    val vlessSavedProfiles: List<SavedVlessProfile> = emptyList(),
    val vlessActiveProfileId: String = "",
    // ── Wave 1 cleanup: vlessLab* is legacy single-slot storage, superseded by
    // vlessSavedProfiles / vlessActiveProfileId. Kept for migration only; UI must
    // not show these. See effectiveVless*() below.
    @Deprecated("Use vlessSavedProfiles + vlessActiveProfileId", ReplaceWith("vlessSavedProfiles"))
    val vlessLabUri: String = "",
    @Deprecated("Use vlessSavedProfiles", ReplaceWith("vlessSavedProfiles"))
    val vlessLabCleanEndpoint: String = "",
    @Deprecated("Use vlessSavedProfiles", ReplaceWith("vlessSavedProfiles"))
    val vlessLabTunnelCleanEndpoint: String = "",
    // Product decision: scanning is user-initiated, so fresh installs default to MANUAL_ONLY.
    // SMART_AUTO and ALWAYS_FRESH remain opt-in choices on the Clean IP Scanner screen, and
    // persisted settings keep whatever policy the user already picked.
    val vlessScanPolicy: VlessCleanScanPolicy = VlessCleanScanPolicy.MANUAL_ONLY,
    val vlessScanPoolScope: VlessCleanPoolScope = VlessCleanPoolScope.MULTI_CDN_PRO,
    val vlessScanMultiPort: Boolean = true,
    val vlessCustomCleanIps: String = "",
    val vlessCloudFeedEnabled: Boolean = true,
    val vlessCloudFeedUrl: String = "https://raw.githubusercontent.com/xgonce/Cloudflare_IP/main/result.csv",
    val vlessPoolCachedCount: Int = 0,
    val vlessPoolTotalSourceCount: Int = 0,
    val vlessPoolUpdatedAtEpochMs: Long = 0L,
    val vlessLastDirectScanEpochMs: Long = 0L,
    val vlessLastTunnelScanEpochMs: Long = 0L,
    @Deprecated("Legacy topology mapping — use vlessConnectionMode", ReplaceWith("vlessConnectionMode"))
    val vlessLabUseShroudly: Boolean = true,
    @Deprecated("Legacy topology mapping — use vlessConnectionMode", ReplaceWith("vlessConnectionMode"))
    val vlessLabTopology: VlessChainTopology = VlessChainTopology.SHROUDLY_TO_VLESS,
    val vlessLabAetherHop: VlessAetherHop = VlessAetherHop.WARP_AUTO,
    val vlessLabAutoFallbackAether: Boolean = false,
    // GP-01: Zero-Server-Change 0-RTT Warm Pool, ObfsParams WS Padding/Slicing & Staggered Race
    val vlessWarmPoolEnabled: Boolean = true,
    val vlessWsObfsPaddingEnabled: Boolean = true,
    val vlessStaggeredRaceEnabled: Boolean = true,
    /** Prefer clean IPv6 Anycast & AAAA records when global IPv6 is active on the physical link (e.g. MCI). */
    val vlessPreferIpv6: Boolean = true,
    /** Opt-in full-duplex persistent CMD_UDP streams; legacy one-shot UDP remains the default. */
    val vlessPersistentUdpEnabled: Boolean = false,
    /** One-time migration marker ensuring pre-existing `preset-*` Aether profiles upgrade to `IpStackMode.AUTO`. */
    val starterPresetsMigratedToAutoIp: Boolean = false,
    /** One-time migration marker upgrading `preset-tor-bridges` to `FORCED_BRIDGES` + `IpStackMode.AUTO`. */
    val starterTorPresetMigratedToForcedBridges: Boolean = false,
    /** One-time migration marker clearing legacy `exitLocSpec = "!IR,RU"` on `preset-gool` & upgrading Psiphon/Tor startup budgets. */
    val starterGoolAndOverlayBudgetsMigrated: Boolean = false,
    // P4-01 Censorship-resistant subscriptions (Ed25519-pinned, never overwrites personal profiles)
    val profileSubscriptions: List<com.arena.vpn.data.ProfileSubscription> = emptyList(),
    // P4-03 Secure automation (Tasker/MacroDroid/Bixby) — disabled by default, pin-gated
    val automationEnabled: Boolean = false,
    val automationSecretPin: String = "",
    // Prompt state defaults preserve compatibility with stores from older releases.
    val batteryOptPromptEnabled: Boolean = true,
    val batteryOptPromptDismissed: Boolean = false,
    val batteryOptPromptSuppressedUntilEpochMs: Long = 0L
) {
    fun shouldShowBatteryOptPrompt(isConnected: Boolean, isUnrestricted: Boolean, nowMs: Long): Boolean =
        batteryOptPromptEnabled && !batteryOptPromptDismissed && isConnected && !isUnrestricted &&
            nowMs >= batteryOptPromptSuppressedUntilEpochMs

    fun isVlessEngineSelected(): Boolean =
        engineMode == CoreEngineMode.VLESS_ENGINE ||
            (engineMode == CoreEngineMode.SHROUDLY_DIRECT && shroudlyChainMode == ShroudlyChainMode.VLESS_WS)

    /**
     * Legacy one-shot VLESS-over-WebSocket (`vlessPersistentUdpEnabled == false`) opens a brand-new
     * TLS + WebSocket stream per UDP datagram — Cloudflare Workers do not relay `CMD_UDP`, and even
     * Xray/sing-box VPS backends suffer severe head-of-line stream churn if QUIC/HTTP3 floods UDP:443.
     * Keep `dropQuicOnWs = true` whenever persistent `CMD_UDP` v2 is disabled so apps fall back to TCP
     * in 0ms instead of hanging 15s on QUIC blackholes!
     */
    fun effectiveVlessDropQuicOnWs(): Boolean =
        if (!vlessPersistentUdpEnabled) true else shroudlyDropQuic

    /**
     * Allows IPv6 Anycast / `AAAA` fallback on live dual-stack links (`DUAL_PREFER_V4` / `DUAL_PREFER_V6` /
     * `IPV6_ONLY`) while strictly suppressing IPv6 on `IPV4_ONLY` (broken/phantom CPE router RA).
     */
    fun effectiveVlessAllowIpv6Fallback(): Boolean =
        vlessIpv6Pin != AutoSenseToggleMode.FORCE_OFF && (!shroudlyIpv4Only || vlessPreferIpv6)

    /**
     * `BUG-2026-233`: should an IPv6 edge be *ranked first*, not merely allowed to compete?
     *
     * [effectiveVlessAllowIpv6Fallback] answers "may v6 be used at all". The Clean IP scan needs a
     * different answer: with `vlessPreferIpv6` (the default) a scanning wire should put a
     * comparable v6 edge ahead of its v4 twin. `FORCE_ON` means "on, unless the user is IPv4-only",
     * and `AUTO` defers to `vlessPreferIpv6` — which the user turns off together with `FORCE_OFF`.
     *
     * Only consulted when [effectiveVlessAllowIpv6Fallback] is true, so `FORCE_OFF` still wins.
     */
    fun effectiveVlessPreferIpv6(): Boolean = when (vlessIpv6Pin) {
        AutoSenseToggleMode.FORCE_ON -> !shroudlyIpv4Only
        AutoSenseToggleMode.FORCE_OFF -> false
        AutoSenseToggleMode.AUTO -> vlessPreferIpv6 && !shroudlyIpv4Only
    }

    /**
     * Smart Wi-Fi Modem Guard is active strictly when enabled in settings AND the underlying
     * physical non-VPN link is Wi-Fi (`TRANSPORT_WIFI`), preserving 100% cellular behavior.
     */
    fun isWifiModemGuardEffective(isPhysicalWifi: Boolean): Boolean =
        when (routerSafeSensePolicy) {
            AutoSenseToggleMode.FORCE_ON -> true
            AutoSenseToggleMode.FORCE_OFF -> false
            AutoSenseToggleMode.AUTO -> wifiModemGuard && isPhysicalWifi
        }

    fun hasAnyManualSensePin(): Boolean =
        globalIpFamilyPolicy != GlobalIpFamilyPolicy.AUTO_SENSE ||
            quicSensePolicy != AutoSenseToggleMode.AUTO ||
            mtuSensePolicy != AutoSenseToggleMode.AUTO ||
            routerSafeSensePolicy != AutoSenseToggleMode.AUTO ||
            carrierSensePolicy != AutoSenseToggleMode.AUTO ||
            shroudlyIpv4Pin != AutoSenseToggleMode.AUTO ||
            vlessIpv6Pin != AutoSenseToggleMode.AUTO ||
            tunIpv6Pin != AutoSenseToggleMode.AUTO

    fun resetAllSenseToAuto(): GlobalSettings = copy(
        smartNetworkSenseEnabled = true,
        globalIpFamilyPolicy = GlobalIpFamilyPolicy.AUTO_SENSE,
        quicSensePolicy = AutoSenseToggleMode.AUTO,
        mtuSensePolicy = AutoSenseToggleMode.AUTO,
        routerSafeSensePolicy = AutoSenseToggleMode.AUTO,
        carrierSensePolicy = AutoSenseToggleMode.AUTO,
        shroudlyIpv4Pin = AutoSenseToggleMode.AUTO,
        vlessIpv6Pin = AutoSenseToggleMode.AUTO,
        tunIpv6Pin = AutoSenseToggleMode.AUTO
    )

    @Suppress("DEPRECATION")
    fun effectiveVlessConnectionMode(): VlessConnectionMode {
        if (engineMode == CoreEngineMode.VLESS_ENGINE) {
            return vlessConnectionMode
        }
        // Legacy migration mapping when coming from older ShroudlyChainMode.VLESS_WS state
        return when (vlessLabTopology) {
            VlessChainTopology.SHROUDLY_TO_VLESS ->
                if (vlessLabUseShroudly) VlessConnectionMode.SHROUDLY_TO_VLESS else VlessConnectionMode.DIRECT
            VlessChainTopology.SHROUDLY_AETHER_VLESS ->
                if (vlessLabUseShroudly) VlessConnectionMode.SHROUDLY_AETHER_VLESS else VlessConnectionMode.AETHER_TO_VLESS
            VlessChainTopology.SHROUDLY_VLESS_AETHER ->
                if (vlessLabUseShroudly) VlessConnectionMode.SHROUDLY_VLESS_AETHER else VlessConnectionMode.VLESS_TO_AETHER
        }
    }

    @Suppress("DEPRECATION")
    fun effectiveVlessUri(): String {
        val fromActive = vlessSavedProfiles.firstOrNull { it.id == vlessActiveProfileId }?.uri?.trim().orEmpty()
        return if (fromActive.isNotEmpty()) fromActive else vlessLabUri.trim()
    }

    @Suppress("DEPRECATION")
    fun effectiveVlessCleanEndpoint(): String {
        val activeProf = vlessSavedProfiles.firstOrNull { it.id == vlessActiveProfileId }
        val profClean = activeProf?.cleanEndpoint?.trim().orEmpty()
        return if (profClean.isNotEmpty()) profClean else vlessLabCleanEndpoint.trim()
    }

    @Suppress("DEPRECATION")
    fun effectiveVlessTunnelCleanEndpoint(): String {
        val activeProf = vlessSavedProfiles.firstOrNull { it.id == vlessActiveProfileId }
        val profTunnel = activeProf?.tunnelCleanEndpoint?.trim().orEmpty()
        if (profTunnel.isNotEmpty()) return profTunnel
        if (vlessLabTunnelCleanEndpoint.trim().isNotEmpty()) return vlessLabTunnelCleanEndpoint.trim()
        return effectiveVlessCleanEndpoint()
    }

    fun effectiveVlessCleanEndpointForContext(viaPreTunnel: Boolean): String =
        if (viaPreTunnel) effectiveVlessTunnelCleanEndpoint() else effectiveVlessCleanEndpoint()

    fun currentVlessScanBinding(): VlessScanBinding = VlessScanBinding(
        profileId = vlessActiveProfileId,
        uri = effectiveVlessUri(),
        connectionMode = effectiveVlessConnectionMode()
    )

    fun matchesVlessScanBinding(binding: VlessScanBinding): Boolean =
        vlessActiveProfileId == binding.profileId &&
            effectiveVlessUri().trim() == binding.uri.trim() &&
            effectiveVlessConnectionMode() == binding.connectionMode

    fun lastVlessScanEpochMsForContext(viaPreTunnel: Boolean): Long {
        val activeProf = vlessSavedProfiles.firstOrNull { it.id == vlessActiveProfileId }
        if (activeProf != null) {
            // Zero is meaningful for a saved profile: it has never been scanned. Falling back to
            // the process-global legacy timestamp would attribute another profile's scan to it.
            return if (viaPreTunnel) activeProf.lastTunnelScanEpochMs else activeProf.lastDirectScanEpochMs
        }
        return if (viaPreTunnel) vlessLastTunnelScanEpochMs else vlessLastDirectScanEpochMs
    }

    /**
     * True when a connect would run under the manual-scan policy with no saved Clean IP in either
     * context (direct or pre-tunnel): connecting now would silently fall back to the profile's own
     * host, so the UI offers an explicit "scan now / connect without scan" choice instead. The
     * service never scans on its own in this policy regardless of this prompt.
     */
    fun vlessCleanScanPromptNeeded(): Boolean =
        vlessScanPolicy == VlessCleanScanPolicy.MANUAL_ONLY &&
            isVlessEngineSelected() &&
            effectiveVlessCleanEndpoint().isBlank() &&
            effectiveVlessTunnelCleanEndpoint().isBlank()
}

@Serializable
data class PersistedStore(
    val activeProfileId: String,
    val profiles: List<ArenaProfile>,
    val settings: GlobalSettings = GlobalSettings()
)

@Serializable
enum class RecommendedStrategy {
    MASQUE_H3,
    MASQUE_H2_FRAGMENT,
    WIREGUARD_NOIZE,
    GOOL_TWO_HOP,
    EMERGENCY_OVERLAY
}

/**
 * Where the censor acts, from four probes on two edge addresses: one name the
 * edge always answers, two names a name filter drops, and the first name again
 * on a second address. A name that fails on its own says nothing — the address,
 * the port or the whole path could be what failed — so the verdict always comes
 * from a contrast.
 */
@Serializable
enum class SenseDpiScope {
    /** No name was filtered: at least one expected-blocked name got a handshake back. */
    OPEN,

    /** The reference name answered and both expected-blocked names did not. */
    SNI_FILTERED,

    /** The reference name failed on one edge address and answered on another. */
    IP_FILTERED,

    /** Nothing to attribute the failure to; never presented as a verdict. */
    UNKNOWN
}

/**
 * Whether the network kills a large upload after the handshake succeeded.
 * [SKIPPED] is the automatic path: the 64 KiB probe runs only when the user asks
 * for a diagnosis, because it costs data.
 */
@Serializable
enum class SenseUploadVolume {
    OK,
    CUT,
    UNKNOWN,
    SKIPPED
}

@Serializable
data class NetworkDiagnosisResult(
    val udpQuicReachable: Boolean = false,
    val udpRttMs: Long = 0L,
    val bestUdpPeer: String = "",
    val tcpTlsFragmentReachable: Boolean = false,
    val tcpRttMs: Long = 0L,
    val bestTcpPeer: String = "",
    val cloudflareEdgeReachable: Boolean = false,
    val dnsPoisoned: Boolean = false,
    val recommendedStrategy: RecommendedStrategy = RecommendedStrategy.MASQUE_H3,
    val elapsedMs: Long = 0L,
    val diagnosedAtEpochMs: Long = 0L,
    val dpiScope: SenseDpiScope = SenseDpiScope.UNKNOWN,
    val uploadVolume: SenseUploadVolume = SenseUploadVolume.SKIPPED
)

@Serializable
data class CachedEndpointEntry(
    val endpoint: String,
    val protocol: AetherProtocol,
    val rttMs: Long = 0L,
    val lastSuccessEpochMs: Long = 0L,
    val failCount: Int = 0
)

/** A VLESS Clean-IP hit, scoped by the physical network and a hashed VLESS target/route key. */
@Serializable
data class CachedVlessEndpointEntry(
    val endpoint: String,
    val rttMs: Long = 0L,
    val lastSuccessEpochMs: Long = 0L,
    val failCount: Int = 0
)

@Serializable
data class CachedNetworkSlot(
    val networkHash: String,
    val networkLabel: String,
    val bestEndpoints: List<CachedEndpointEntry> = emptyList(),
    /** Opaque target/route hashes keep VLESS endpoints separate without persisting UUIDs or host text. */
    val vlessEndpointSets: Map<String, List<CachedVlessEndpointEntry>> = emptyMap(),
    val lastWorkingProtocol: AetherProtocol? = null,
    val lastDiagnosis: NetworkDiagnosisResult? = null,
    val lastSense: NetworkSenseSnapshot? = null,
    val preferTcpUntilEpochMs: Long = 0L,
    val lastBurstLossPercent: Int = 0,
    /**
     * Fix-13 (Log-13): how long IPv4 is known to be a *trap* on this network, in epoch ms.
     *
     * The sense probe answers a question the user never asked: "does IPv4 work to 1.1.1.1?".
     * On MCI the answer is a fast, complete TLS handshake — 59 ms — while the carrier's path to
     * the actual CDN edge is a transparent TCP proxy that completes the handshake and then never
     * carries a byte. So the sense result is `DUAL_PREFER_V4`, IPv4 goes first, and every
     * automatic path fails the same way, which is why the field report is "I have to set it by
     * hand on MCI".
     *
     * This field records the *observed* failure instead of the probe's opinion: while it is in
     * the future, IPv6 is tried first for VLESS. Learning only from real traffic, and it expires
     * on its own if the network changes back.
     */
    val v4TrapUntilEpochMs: Long = 0L,
    /** Consecutive VLESS streams that got the 101/response header on IPv4 and then carried no body. */
    val v4TrapStrikes: Int = 0,
    /**
     * LN-31.1 — per-network learned engine preset (BUG-2026-197). Key is origin host
     * (lowercased, no trailing dot), value is native preset index. Network separation
     * comes from the slot name (networkHash), not from the key. TTL 24h, cap 16,
     * coldest evicted first. Empty map means nothing learned.
     */
    val enginePresets: Map<String, Int> = emptyMap(),
    val enginePresetsAtEpochMs: Long = 0L,
    val updatedAtEpochMs: Long = 0L
)

@Serializable
data class NetworkCacheDatabase(
    val slots: Map<String, CachedNetworkSlot> = emptyMap(),
    // Absent in old files: their gateway winners may actually be overlay relays.
    val schemaVersion: Int = 0
)

@Serializable
data class RuntimeTelemetry(
    val phase: TunnelPhase = TunnelPhase.DISCONNECTED,
    val activeProfileId: String = "",
    val activeProfileName: String = "",
    val protocolSummary: String = "MASQUE H3",
    val vpnMode: VpnRunMode = VpnRunMode.TUN_VPN,
    val socksListen: String = "127.0.0.1:1819",
    val httpListen: String = "",
    val activeEndpoint: String = "",
    val exitIp: String = "",
    val exitCountry: String = "",
    val exitColo: String = "",
    val rttMs: Long = 0L,
    val warpEnabled: Boolean = false,
    val connectedAtEpochMs: Long = 0L,
    val uptimeSecs: Long = 0L,
    val upBytes: Long = 0L,
    val downBytes: Long = 0L,
    val upSpeedBps: Long = 0L,
    val downSpeedBps: Long = 0L,
    val lastError: String = "",
    // Phase 1 Smart Auto-Pilot, Diagnosis & Self-Healing Telemetry
    val autoPilotActive: Boolean = false,
    val autoPilotStep: Int = 0,
    val autoPilotTotalSteps: Int = 0,
    val autoPilotStageLabel: String = "",
    val autoRecoveriesCount: Int = 0,
    val networkLabel: String = "",
    val diagnosis: NetworkDiagnosisResult? = null,
    // Dual-Engine & Shroudly Direct / Chained Live Telemetry
    val engineMode: CoreEngineMode = CoreEngineMode.AETHER_TUNNEL,
    val shroudlyChainMode: ShroudlyChainMode = ShroudlyChainMode.DIRECT,
    val shroudlyFrontEndActive: Boolean = false,
    val shroudlyFrontPort: Int = 0,
    val shroudlyDirectStallSuspected: Boolean = false,
    val shroudlyDesyncCount: Long = 0L,
    val shroudlyUdpDesyncCount: Long = 0L,
    val shroudlyDomesticBypassCount: Long = 0L,
    val shroudlyLearnedHosts: Int = 0,
    val shroudlyAdsBlocked: Long = 0L,
    val shroudlyAdBlockRules: Long = 0L,
    val shroudlyActiveDns: String = "",
    val shroudlyIpBlockService: String = "",
    val shroudlyIpBlockEndpoint: String = "",
    val shroudlyDetourActive: Boolean = false,
    val shroudlyDetourPort: Int = 0,
    val shroudlyDetourLabel: String = "",
    val shroudlyDetourRoutedCount: Long = 0L,
    val shroudlyUserBlockedCount: Long = 0L,
    val shroudlyOnlyModeActive: Boolean = false,
    val shroudlyLiveConns: List<ShroudlyDomainConnRow> = emptyList(),
    // Phase 3 (P3-03) Post-Connect & On-Demand Security / Leak Self-Test Report
    val leakReport: LeakTestReport? = null,
    // Smart Network Sense (`SNS-01..05`) Live Wire Snapshot
    val networkSense: NetworkSenseSnapshot? = null
)

@Serializable
enum class LeakVerdict {
    IDLE,
    RUNNING,
    SECURE,
    SHIELDED_DIRECT,
    PROXY_ONLY_INFO,
    WARNING,
    LEAK_DETECTED
}

@Serializable
enum class LeakCheckBadge {
    PASS,
    INFO,
    WARN,
    FAIL
}

@Serializable
data class LeakTestReport(
    val verdict: LeakVerdict = LeakVerdict.IDLE,
    val dnsBadge: LeakCheckBadge = LeakCheckBadge.INFO,
    val dnsSummaryFa: String = "",
    val dnsSummaryEn: String = "",
    val ipv4Badge: LeakCheckBadge = LeakCheckBadge.INFO,
    val ipv4SummaryFa: String = "",
    val ipv4SummaryEn: String = "",
    val ipv6Badge: LeakCheckBadge = LeakCheckBadge.INFO,
    val ipv6SummaryFa: String = "",
    val ipv6SummaryEn: String = "",
    val lockdownBadge: LeakCheckBadge = LeakCheckBadge.INFO,
    val lockdownSummaryFa: String = "",
    val lockdownSummaryEn: String = "",
    val isSystemLockdownActive: Boolean = false,
    val isAlwaysOnEnabled: Boolean = false,
    val physicalIspIp: String = "",
    val tunnelExitIp: String = "",
    val tunnelExitCountry: String = "",
    val tunnelPingMs: Long = 0L,
    val elapsedMs: Long = 0L,
    val testedAtEpochMs: Long = 0L
) {
    fun headline(lang: AppLanguage): String {
        val isFa = lang == AppLanguage.PERSIAN
        return when (verdict) {
            LeakVerdict.IDLE -> if (isFa) "تست امنیت و عدم نشت آماده اجراست" else "Tunnel leak self-test ready"
            LeakVerdict.RUNNING -> if (isFa) "در حال بررسی نشت DNS / IPv4 / IPv6..." else "Checking DNS / IPv4 / IPv6 probes..."
            LeakVerdict.SECURE -> if (isFa) "بررسی‌های محدود انجام شد؛ بدون تضمین نبود نشت" else "Limited checks passed • Not a leak-free guarantee"
            LeakVerdict.SHIELDED_DIRECT -> if (isFa) "حالت Direct • بررسی نمونهٔ DNS (IP مستقیم)" else "Direct mode • DNS canary checked (Direct IP)"
            LeakVerdict.PROXY_ONLY_INFO -> if (isFa) "پراکسی سالم است (حالت Proxy-Only)" else "Local Proxy Clean (Proxy-Only Mode)"
            LeakVerdict.WARNING -> if (isFa) "شواهد ناقص یا هشدار تنظیمات (نیاز به بررسی)" else "Incomplete evidence or configuration warning"
            LeakVerdict.LEAK_DETECTED -> if (isFa) "خطر نشت شناسایی شد! اتصال را بررسی کنید" else "Leak Detected! Inspect Tunnel Routing"
        }
    }

    fun dnsSummary(lang: AppLanguage): String =
        if (lang == AppLanguage.PERSIAN) dnsSummaryFa else dnsSummaryEn

    fun ipv4Summary(lang: AppLanguage): String =
        if (lang == AppLanguage.PERSIAN) ipv4SummaryFa else ipv4SummaryEn

    fun ipv6Summary(lang: AppLanguage): String =
        if (lang == AppLanguage.PERSIAN) ipv6SummaryFa else ipv6SummaryEn

    fun lockdownSummary(lang: AppLanguage): String =
        if (lang == AppLanguage.PERSIAN) lockdownSummaryFa else lockdownSummaryEn
}

@Serializable
data class ShroudlyBlockCheckHostResult(
    val host: String,
    val ok: Boolean,
    val strategy: String = "",
    val rttMs: Int = 0,
    val dnsBlocked: Boolean = false
)

@Serializable
data class ShroudlyLearnedEntry(
    val kind: String,
    val scope: String,
    val host: String,
    val technique: String,
    val timestampMs: Long
)

@Serializable
data class ShroudlyLearnedState(
    val available: Boolean = false,
    val entries: List<ShroudlyLearnedEntry> = emptyList(),
    val message: String = ""
)

@Serializable
data class ShroudlyBlockCheckState(
    val running: Boolean = false,
    val completed: Boolean = false,
    val customTargets: Boolean = false,
    val validityToken: String = "",
    val pack: ShroudlyBlockCheckPack = ShroudlyBlockCheckPack.GENERAL,
    val totalHosts: Int = 5,
    val results: List<ShroudlyBlockCheckHostResult> = emptyList(),
    val recommendedC11Strategy: String = "",
    val recommendedPreset: ShroudlyStrategyPreset = ShroudlyStrategyPreset.AUTO,
    val openedCount: Int = 0,
    val elapsedMs: Long = 0L,
    val error: String = ""
)

@Serializable
data class CoreLogItem(
    val seq: Long,
    val tsMs: Long,
    val level: String,
    val message: String
)

@Serializable
data class SmartScanCandidatePreview(
    val profile: ArenaProfile,
    val roleBadgeFa: String,
    val roleBadgeEn: String,
    val score: Int,
    val measuredRttMs: Long = 0L,
    val reasonFa: String = "",
    val reasonEn: String = ""
)

@Serializable
data class SmartNetworkScanState(
    val running: Boolean = false,
    val completed: Boolean = false,
    val deepMode: Boolean = true,
    val packMode: Boolean = true,
    val stageNum: Int = 0,
    val totalStages: Int = 6,
    val progressPercent: Int = 0,
    val stageLabelFa: String = "",
    val stageLabelEn: String = "",
    val findingsFa: List<String> = emptyList(),
    val findingsEn: List<String> = emptyList(),
    val networkLabel: String = "",
    val summaryFa: String = "",
    val summaryEn: String = "",
    val udpReachable: Boolean = false,
    val tcpReachable: Boolean = false,
    val wgReachable: Boolean = false,
    val plainTlsBlocked: Boolean = false,
    val dnsPoisoned: Boolean = false,
    val ipv6Reachable: Boolean = false,
    val burstLossPercent: Int = 0,
    val recommendedMtu: Int = 1280,
    val elapsedMs: Long = 0L,
    val candidates: List<SmartScanCandidatePreview> = emptyList(),
    val error: String = ""
)

@Serializable
data class AppUpdateState(
    val checking: Boolean = false,
    val checkedOnce: Boolean = false,
    val updateAvailable: Boolean = false,
    val privateOrManualOnly: Boolean = false,
    val latestTitle: String = "",
    val latestVersionName: String = "",
    val latestVersionCode: Int = 0,
    val latestCommit: String = "",
    val latestNativeStamp: String = "",
    val publishedAt: String = "",
    val changelog: String = "",
    val downloadUrl: String = "",
    val apiAssetDownloadUrl: String = "",
    val releaseTag: String = "",
    val releasePageUrl: String = "",
    val statusFa: String = "",
    val statusEn: String = "",
    /** Only states obtained from GitHub API over HTTPS or a pinned, valid signed manifest may be cached for downloads. */
    val trustedDownloadSource: Boolean = false
)


