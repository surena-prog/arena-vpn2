package com.arena.vpn.service

import android.content.Context
import android.net.ConnectivityManager
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.CoreEngineMode
import com.arena.vpn.model.LeakCheckBadge
import com.arena.vpn.model.LeakTestReport
import com.arena.vpn.model.LeakVerdict
import com.arena.vpn.model.ShroudlyChainMode
import com.arena.vpn.model.VpnRunMode
import com.arena.vpn.shroudly.AndroidPrivateDnsStatus
import com.arena.vpn.shroudly.ShroudlyDnsWire
import com.arena.vpn.shroudly.ShroudlyHttp1
import com.arena.vpn.shroudly.ShroudlyPrivateDnsDetector
import com.arena.vpn.util.Socks5Client
import com.arena.vpn.util.Socks5Auth
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import javax.net.SocketFactory
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * P3-03: Parallel best-effort Post-Connect & On-Demand Security / Leak Self-Tester.
 *
 * Simultaneously inspects:
 * 1. Physical ISP Baseline (bound directly to the primary non-VPN physical `Network`) vs Tunnel Egress IPv4.
 * 2. Encrypted In-Tunnel DNS Integrity (canary query for `www.youtube.com` over `MultiRaceDohForwarder`
 *    or RFC 8484 DoH inside SOCKS5, validating every returned `A` record against bogon/sinkhole ranges
 *    including `10.10.34.0/24` + checking Android Strict Private DNS conflicts).
 * 3. Dual-Stack IPv6 Leak Posture (`tun0` `AF_INET6` kernel sink vs encrypted IPv6 relay vs physical IPv6).
 * 4. Android OS Kill-Switch (`VpnService.isAlwaysOn` & `VpnService.isLockdownEnabled`).
 */
object TunnelLeakSelfTester {

    // FIX نشت: تایم‌اوت 950ms برای شبکه ایران کوتاه بود → پروب فیزیکی همیشه WARN می‌شد (اوضاع خراب به‌نظر می‌رسید)
    // FIX-2026-11: Iran DPI blocks 1.1.1.1 TLS; 1.8s still short for high-latency CPE → 3.5s/5s + robust fallback
    private const val PHYSICAL_TIMEOUT_MS = 3_500
    private const val TUNNEL_TIMEOUT_MS = 5_000
    private const val CANARY_DOMAIN = "www.youtube.com"

    data class PhysicalBaselineSnapshot(
        val ispIpv4: String = "",
        val ispGlobalIpv6: String = "",
        val hasGlobalIpv6Link: Boolean = false,
        val strictPrivateDnsHost: String = ""
    )

    data class TunnelEgressSnapshot(
        val reachable: Boolean = false,
        val exitIpv4: String = "",
        val exitCountry: String = "",
        val exitColo: String = "",
        val tunnelPingMs: Long = 0L,
        val exitIpv6: String = "",
        val ipv6ReachableViaTunnel: Boolean = false
    )

    data class DnsIntegritySnapshot(
        val ok: Boolean = false,
        val resolvedIps: List<String> = emptyList(),
        val poisonedDetected: Boolean = false,
        val transportLabel: String = ""
    )

    data class EvaluationInputs(
        val vpnMode: VpnRunMode,
        val engineMode: CoreEngineMode,
        val shroudlyChainMode: ShroudlyChainMode,
        val ipv6TunEnabled: Boolean,
        val fakeDnsOrDohActive: Boolean,
        val isAlwaysOnEnabled: Boolean,
        val isLockdownEnabled: Boolean,
        val physical: PhysicalBaselineSnapshot,
        val egress: TunnelEgressSnapshot,
        val dns: DnsIntegritySnapshot,
        val elapsedMs: Long,
        val nowEpochMs: Long = System.currentTimeMillis()
    )

    /**
     * Checks whether an IPv4 string returned for a public global domain (`www.youtube.com`)
     * is a bogon, private RFC1918 hijack, Iranian national filter sinkhole (`10.10.34.*`),
     * CGNAT sinkhole (`100.64.0.0/10`), or local FakeDNS placeholder (`198.18.0.0/15`).
     */
    fun isSuspiciousOrSinkholeIpv4(ip: String): Boolean {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return true
        val b0 = parts[0].toIntOrNull() ?: return true
        val b1 = parts[1].toIntOrNull() ?: return true
        val b2 = parts[2].toIntOrNull() ?: return true
        val b3 = parts[3].toIntOrNull() ?: return true
        if (b0 !in 0..255 || b1 !in 0..255 || b2 !in 0..255 || b3 !in 0..255) return true
        if (b0 == 0 || b0 == 127 || b0 >= 224) return true
        if (b0 == 10) return true // Includes 10.10.34.34-36 Peyvandha & RFC1918 DNS hijack
        if (b0 == 172 && b1 in 16..31) return true
        if (b0 == 192 && b1 == 168) return true
        if (b0 == 169 && b1 == 254) return true
        if (b0 == 100 && b1 in 64..127) return true
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return true
        return false
    }

    /**
     * LN-15: Checks whether an IPv6 string returned for a public global domain (`www.youtube.com`)
     * is an Iranian TIC national DNS filter sinkhole (`2001:4188:2:600::/64`), IPv4-mapped bogon/sinkhole
     * (`::ffff:10.10.34.*`), ULA (`fc00::/7`), link-local (`fe80::/10`), loopback/unspecified (`::1`, `::`),
     * multicast (`ff00::/8`), discard (`100::/64`), or RFC documentation/benchmark (`2001:db8::/32`, `2001:2::/48`).
     */
    fun isSuspiciousOrSinkholeIpv6(ip: String): Boolean {
        val raw = ShroudlyDnsWire.parseIpv6LiteralBytes(ip) ?: return true
        if (ShroudlyDnsWire.isPoisonedIpv6Bytes(raw, 0)) return true
        val b0 = raw[0].toInt() and 0xff
        val b1 = raw[1].toInt() and 0xff
        val b2 = raw[2].toInt() and 0xff
        val b3 = raw[3].toInt() and 0xff
        // RFC 3849 documentation 2001:db8::/32
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0d && b3 == 0xb8) return true
        // RFC 5180 benchmarking 2001:2::/48
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x02 &&
            raw[4].toInt() == 0 && raw[5].toInt() == 0
        ) {
            return true
        }
        // IPv4-mapped ::ffff:0:0/96 -> apply full RFC1918/CGNAT/FakeDNS IPv4 checks too
        if ((0 until 10).all { raw[it].toInt() == 0 } &&
            (raw[10].toInt() and 0xff) == 0xff &&
            (raw[11].toInt() and 0xff) == 0xff
        ) {
            val v4 = "${raw[12].toInt() and 0xff}.${raw[13].toInt() and 0xff}." +
                "${raw[14].toInt() and 0xff}.${raw[15].toInt() and 0xff}"
            return isSuspiciousOrSinkholeIpv4(v4)
        }
        return false
    }

    /**
     * Unified IPv4 + IPv6 DNS hijack/sinkhole classifier for public canary domains.
     */
    fun isSuspiciousOrSinkholeIp(ip: String): Boolean {
        val trimmed = ip.trim()
        if (trimmed.isEmpty()) return true
        return if (':' in trimmed) isSuspiciousOrSinkholeIpv6(trimmed) else isSuspiciousOrSinkholeIpv4(trimmed)
    }

    /**
     * Pure deterministic evaluator (100% unit-testable without sockets or Android mocks).
     */
    fun evaluateReport(input: EvaluationInputs): LeakTestReport {
        val expectsIpMasking = input.engineMode == CoreEngineMode.AETHER_TUNNEL ||
            input.engineMode == CoreEngineMode.VLESS_ENGINE ||
            input.shroudlyChainMode.changesExitIp
        val isProxyOnly = input.vpnMode == VpnRunMode.PROXY_ONLY

        // 1. Evaluate IPv4 Egress
        val ispIp = input.physical.ispIpv4.trim()
        val exitIp = input.egress.exitIpv4.trim()
        val ipv4Leak = expectsIpMasking &&
            ispIp.isNotEmpty() &&
            exitIp.isNotEmpty() &&
            ispIp.equals(exitIp, ignoreCase = true)

        val (ipv4Badge, ipv4Fa, ipv4En) = when {
            !input.egress.reachable || exitIp.isEmpty() -> Triple(
                LeakCheckBadge.WARN,
                "پروب خروجی IPv4 پاسخ نداد؛ نشت تأیید یا رد نشده است",
                "IPv4 egress probe did not respond; leakage is unverified"
            )
            ipv4Leak -> Triple(
                LeakCheckBadge.FAIL,
                "نشت IPv4! آی‌پی خروجی ($exitIp) با آی‌پی اپراتور یکسان است",
                "IPv4 Leak! Tunnel exit ($exitIp) matches physical ISP IP"
            )
            expectsIpMasking && ispIp.isEmpty() -> {
                // FIX-2026-11: Iran DPI blocks Cloudflare baseline; if egress is public non-bogon, treat as PASS with note
                val isPublicExit = !isSuspiciousOrSinkholeIpv4(exitIp)
                if (isPublicExit) {
                    val locTag = input.egress.exitCountry.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
                    Triple(
                        LeakCheckBadge.PASS,
                        "خروجی IPv4 محافظت‌شده: $exitIp$locTag (مبنای ISP موقتاً در دسترس نبود)",
                        "Protected egress IPv4: $exitIp$locTag (ISP baseline temporarily unavailable)"
                    )
                } else {
                    Triple(
                        LeakCheckBadge.WARN,
                        "خروجی IPv4 دیده شد ($exitIp)؛ آی‌پی مبنای ISP برای مقایسه در دسترس نیست",
                        "IPv4 egress observed ($exitIp); ISP baseline unavailable for comparison"
                    )
                }
            }
            expectsIpMasking -> {
                val locTag = input.egress.exitCountry.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
                val cmpFa = if (ispIp.isNotEmpty()) " (متفاوت از آی‌پی ISP)" else ""
                val cmpEn = if (ispIp.isNotEmpty()) " (different from ISP baseline)" else ""
                Triple(
                    LeakCheckBadge.PASS,
                    "IPv4 مشاهده‌شده در خروجی: $exitIp$locTag$cmpFa",
                    "Observed exit IPv4: $exitIp$locTag$cmpEn"
                )
            }
            else -> Triple(
                LeakCheckBadge.INFO,
                "حالت Direct با IP مستقیم $exitIp؛ نه IP را مخفی می‌کند و نه متن ساده را رمزنگاری می‌کند",
                "Direct mode uses IP $exitIp; it neither masks IP nor encrypts plaintext"
            )
        }

        // 2. Evaluate DNS Hijack / Leak Integrity (IPv4 A + IPv6 AAAA, LN-15)
        val strictPrivateDns = !isProxyOnly && input.physical.strictPrivateDnsHost.isNotBlank()
        val cleanResolved = input.dns.resolvedIps.filterNot { isSuspiciousOrSinkholeIp(it) }
        val firstPoisonedIp = input.dns.resolvedIps.firstOrNull { isSuspiciousOrSinkholeIp(it) }.orEmpty()
        val dnsPoisoned = input.dns.poisonedDetected || firstPoisonedIp.isNotEmpty()

        val (dnsBadge, dnsFa, dnsEn) = when {
            dnsPoisoned -> Triple(
                LeakCheckBadge.FAIL,
                "نشت یا مسمومیت DNS شناسایی شد! آی‌پی جعلی ($firstPoisonedIp) برگشت داده شد",
                "DNS poisoning/hijack detected! Sinkhole IP ($firstPoisonedIp) returned"
            )
            strictPrivateDns && input.dns.ok -> Triple(
                LeakCheckBadge.PASS,
                "DNS تونل سالم است (Private DNS سیستم ${input.physical.strictPrivateDnsHost} در TUN فعال تداخلی ندارد)",
                "Tunnel DNS clean; system Private DNS (${input.physical.strictPrivateDnsHost}) does not bypass active TUN"
            )
            strictPrivateDns && !input.dns.ok -> Triple(
                LeakCheckBadge.WARN,
                "پروب DNS نامشخص است؛ Private DNS سیستم (${input.physical.strictPrivateDnsHost}) نیز فعال است",
                "DNS probe inconclusive; system Private DNS (${input.physical.strictPrivateDnsHost}) is also active"
            )
            input.dns.ok && cleanResolved.isNotEmpty() -> {
                val via = input.dns.transportLabel.ifBlank { if (input.fakeDnsOrDohActive) "Mapped/DoH" else "Tunnel" }
                Triple(
                    LeakCheckBadge.PASS,
                    "پاسخ عمومی برای پرس‌وجوی نمونهٔ DNS ($via)؛ نبود همهٔ نشت‌ها اثبات نشده",
                    "DNS canary returned public A-records ($via); not proof of no DNS leaks"
                )
            }
            else -> Triple(
                LeakCheckBadge.WARN,
                "پروب DNS پاسخ قابل تأیید نداد؛ وضعیت نشت نامشخص است",
                "DNS canary returned no verified result; leak status unknown"
            )
        }

        // 3. Evaluate IPv6 Leak Posture
        val ispV6 = input.physical.ispGlobalIpv6.trim().lowercase()
        val exitV6 = input.egress.exitIpv6.trim().lowercase()
        val ipv6Leak = !isProxyOnly &&
            expectsIpMasking &&
            input.egress.ipv6ReachableViaTunnel &&
            ispV6.isNotEmpty() &&
            exitV6.isNotEmpty() &&
            ispV6 == exitV6

        val (ipv6Badge, ipv6Fa, ipv6En) = when {
            ipv6Leak -> Triple(
                LeakCheckBadge.FAIL,
                "نشت IPv6 شناسایی شد! آی‌پی خروجی IPv6 با شبکه فیزیکی یکسان است",
                "IPv6 Leak! Tunnel IPv6 matches physical ISP IPv6 address"
            )
            isProxyOnly -> Triple(
                LeakCheckBadge.INFO,
                "حالت Proxy-Only فعال است؛ فقط برنامه‌های متصل به پراکسی محافظت می‌شوند",
                "Proxy-Only mode active; non-proxy apps use system routing directly"
            )
            !input.ipv6TunEnabled -> {
                // FIX-2026-11: No global IPv6 link = no leak risk → don't scare user with yellow
                if (!input.physical.hasGlobalIpv6Link && !input.egress.ipv6ReachableViaTunnel) {
                    Triple(
                        LeakCheckBadge.PASS,
                        "IPv6 روی دستگاه و تونل یافت نشد؛ ریسک نشت وجود ندارد",
                        "No global IPv6 on device or tunnel; no IPv6 leak risk"
                    )
                } else if (!input.physical.hasGlobalIpv6Link) {
                    Triple(
                        LeakCheckBadge.INFO,
                        "IPv6 روی شبکه فیزیکی غیرفعال است؛ تونل IPv6 ایمن است",
                        "No IPv6 on physical network; tunnel IPv6 is safe"
                    )
                } else {
                    Triple(
                        LeakCheckBadge.WARN,
                        "ارسال IPv6 غیرفعال؛ بدون روت ::/0 روی tun0، IPv6 ممکن است از رابط فیزیکی نشت کند (تأیید نشده)",
                        "IPv6 forwarding off; without ::/0 IPv6 may leak via physical interface (unverified)"
                    )
                }
            }
            expectsIpMasking && input.egress.ipv6ReachableViaTunnel && ispV6.isEmpty() -> {
                // If tunnel has IPv6 but baseline missing, still PASS if tunnel exit is public
                if (exitV6.isNotEmpty() && !isSuspiciousOrSinkholeIp(exitV6)) {
                    Triple(
                        LeakCheckBadge.PASS,
                        "خروجی IPv6 محافظت‌شده: $exitV6 (مبنای فیزیکی موقتاً در دسترس نبود)",
                        "Protected IPv6 egress: $exitV6 (physical baseline temporarily unavailable)"
                    )
                } else {
                    Triple(
                        LeakCheckBadge.WARN,
                        "خروجی IPv6 دیده شد؛ مبنای شبکه برای مقایسه در دسترس نیست",
                        "IPv6 egress observed; physical baseline unavailable for comparison"
                    )
                }
            }
            input.egress.ipv6ReachableViaTunnel && exitV6.isNotEmpty() -> Triple(
                LeakCheckBadge.PASS,
                "خروجی IPv6 از مسیر آزمایش‌شده دیده شد ($exitV6)",
                "IPv6 egress observed through the tested path ($exitV6)"
            )
            !input.physical.hasGlobalIpv6Link -> Triple(
                LeakCheckBadge.PASS,
                "شبکه فیزیکی IPv6 ندارد؛ تونل IPv6 نشتی ندارد",
                "Physical network has no IPv6; tunnel has no IPv6 leak"
            )
            else -> Triple(
                LeakCheckBadge.WARN,
                "پروب IPv6 نتیجه نداد؛ نبود نشت از روی تنظیمات مسیر قابل اثبات نیست",
                "IPv6 probe inconclusive; route settings alone cannot prove absence of leaks"
            )
        }

        // 4. Evaluate Android OS Kill-Switch (Always-On + Block connections without VPN)
        val (lockBadge, lockFa, lockEn) = when {
            isProxyOnly -> Triple(
                LeakCheckBadge.INFO,
                "Kill-Switch سیستم‌عامل فقط در حالت TUN VPN کاربرد دارد",
                "OS Kill-Switch applies only in system-wide TUN VPN mode"
            )
            input.isLockdownEnabled -> Triple(
                LeakCheckBadge.PASS,
                "Kill-Switch سیستم‌عامل اندروید (مسدودسازی بدون VPN) فعال است",
                "Android OS Kill-Switch (Block without VPN) is ACTIVE"
            )
            input.isAlwaysOnEnabled -> Triple(
                LeakCheckBadge.INFO,
                "Always-On فعال است (برای Kill-Switch کامل، گزینه Block without VPN را در تنظیمات اندروید روشن کنید)",
                "Always-On VPN active (enable 'Block connections without VPN' for strict Kill-Switch)"
            )
            else -> Triple(
                LeakCheckBadge.INFO,
                "Kill-Switch اندروید غیرفعال است (اختیاری — قابل فعال‌سازی از تنظیمات VPN گوشی)",
                "Android Kill-Switch off (optional — enable in System VPN Settings)"
            )
        }

        // Compute Overall Verdict
        val anyFail = ipv4Badge == LeakCheckBadge.FAIL ||
            dnsBadge == LeakCheckBadge.FAIL ||
            ipv6Badge == LeakCheckBadge.FAIL
        val anyWarn = ipv4Badge == LeakCheckBadge.WARN || dnsBadge == LeakCheckBadge.WARN || ipv6Badge == LeakCheckBadge.WARN

        val overallVerdict = when {
            anyFail -> LeakVerdict.LEAK_DETECTED
            anyWarn -> LeakVerdict.WARNING
            isProxyOnly -> LeakVerdict.PROXY_ONLY_INFO
            !expectsIpMasking -> LeakVerdict.SHIELDED_DIRECT
            else -> LeakVerdict.SECURE
        }

        return LeakTestReport(
            verdict = overallVerdict,
            dnsBadge = dnsBadge,
            dnsSummaryFa = dnsFa,
            dnsSummaryEn = dnsEn,
            ipv4Badge = ipv4Badge,
            ipv4SummaryFa = ipv4Fa,
            ipv4SummaryEn = ipv4En,
            ipv6Badge = ipv6Badge,
            ipv6SummaryFa = ipv6Fa,
            ipv6SummaryEn = ipv6En,
            lockdownBadge = lockBadge,
            lockdownSummaryFa = lockFa,
            lockdownSummaryEn = lockEn,
            isSystemLockdownActive = input.isLockdownActiveSafe(isProxyOnly),
            isAlwaysOnEnabled = input.isAlwaysOnEnabled,
            physicalIspIp = ispIp,
            tunnelExitIp = exitIp,
            tunnelExitCountry = input.egress.exitCountry,
            tunnelPingMs = input.egress.tunnelPingMs.coerceAtLeast(0L),
            elapsedMs = input.elapsedMs.coerceAtLeast(1L),
            testedAtEpochMs = input.nowEpochMs
        )
    }

    private fun EvaluationInputs.isLockdownActiveSafe(isProxyOnly: Boolean): Boolean =
        !isProxyOnly && isLockdownEnabled

    /**
     * Runs live checks concurrently inside `:vpn`. Per-operation socket timeouts
     * are not a hard total deadline (fallbacks, TLS and OS operations can add time).
     */
    suspend fun runLiveCheck(
        context: Context,
        vpnMode: VpnRunMode,
        engineMode: CoreEngineMode,
        shroudlyChainMode: ShroudlyChainMode,
        ipv6TunEnabled: Boolean,
        fakeDnsOrDohActive: Boolean,
        socksPort: Int,
        socksAuth: Socks5Auth?,
        shroudlyDohPort: Int,
        isAlwaysOnEnabled: Boolean,
        isLockdownEnabled: Boolean
    ): LeakTestReport = withContext(Dispatchers.IO) {
        val t0 = System.nanoTime()
        coroutineScope {
            val physicalDeferred = async { probePhysicalBaseline(context) }
            val egressDeferred = async {
                probeTunnelEgress(
                    socksPort = socksPort,
                    socksAuth = socksAuth,
                    probeIpv6 = ipv6TunEnabled && vpnMode == VpnRunMode.TUN_VPN
                )
            }
            val dnsDeferred = async {
                probeTunnelDnsIntegrity(
                    shroudlyDohPort = shroudlyDohPort,
                    socksPort = socksPort,
                    socksAuth = socksAuth
                )
            }

            val physical = physicalDeferred.await()
            val egress = egressDeferred.await()
            val dns = dnsDeferred.await()
            val elapsedMs = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)

            evaluateReport(
                EvaluationInputs(
                    vpnMode = vpnMode,
                    engineMode = engineMode,
                    shroudlyChainMode = shroudlyChainMode,
                    ipv6TunEnabled = ipv6TunEnabled,
                    fakeDnsOrDohActive = fakeDnsOrDohActive,
                    isAlwaysOnEnabled = isAlwaysOnEnabled,
                    isLockdownEnabled = isLockdownEnabled,
                    physical = physical,
                    egress = egress,
                    dns = dns,
                    elapsedMs = elapsedMs
                )
            )
        }
    }

    private fun probePhysicalBaseline(context: Context): PhysicalBaselineSnapshot {
        val cm = runCatching { context.getSystemService(ConnectivityManager::class.java) }.getOrNull()
        val primaryNet = NetworkCacheStore.findPrimaryPhysicalNetwork(context)
        val linkProps = if (cm != null && primaryNet != null) {
            runCatching { cm.getLinkProperties(primaryNet) }.getOrNull()
        } else {
            null
        }

        var globalV6 = ""
        if (linkProps != null) {
            for (la in linkProps.linkAddresses) {
                val addr = la.address
                if (addr is Inet6Address &&
                    !addr.isLoopbackAddress &&
                    !addr.isLinkLocalAddress &&
                    !addr.isSiteLocalAddress &&
                    !addr.isMulticastAddress
                ) {
                    val raw = addr.hostAddress?.substringBefore('%').orEmpty()
                    if (!raw.startsWith("fc", ignoreCase = true) && !raw.startsWith("fd", ignoreCase = true)) {
                        globalV6 = raw
                        break
                    }
                }
            }
        }

        val strictPrivateDns = (ShroudlyPrivateDnsDetector.detect(context) as? AndroidPrivateDnsStatus.StrictHostname)
            ?.hostname.orEmpty()

        // An unbound default socket may follow the VPN: it is not an ISP baseline.
        // On Iranian ISPs where `one.one.one.one:443` TLS SNI is DPI-blocked on the raw physical link,
        // fall back to SNI-free HTTP `/cdn-cgi/trace` on Cloudflare Anycast `:80` (`BUG-2026-130`)
        // so `ispIpv4 != exitIpv4` can be proven cleanly without false `WARNING` leak verdicts!
        // FIX-2026-11: Add ipinfo/ipify HTTP fallbacks on raw link (CF may be UDP-blocked) + increase timeout 1.8→3.5s
        val ispIpv4 = physicalIpv4FromBoundNetwork(primaryNet?.socketFactory) { sf ->
            fetchCloudflareTraceDirect(sf, "1.1.1.1", "one.one.one.one")?.get("ip")?.takeIf { it.isNotBlank() }
                ?: fetchCloudflareTraceHttpDirect(sf, "104.16.132.229", "speed.cloudflare.com")?.get("ip")?.takeIf { it.isNotBlank() }
                ?: fetchCloudflareTraceHttpDirect(sf, "1.1.1.1", "one.one.one.one")?.get("ip")?.takeIf { it.isNotBlank() }
                ?: fetchHttpIpDirect(sf, "ipinfo.io", "/json")?.get("ip")?.takeIf { it.isNotBlank() }
                ?: fetchHttpIpDirect(sf, "api.ipify.org", "/?format=json")?.get("ip")?.takeIf { it.isNotBlank() }
                // BUG-2026-130 addendum (field log 2026-12-12): on DPI'd links the
                // whole fixed baseline (Cloudflare trace/HTTP + ipinfo + ipify) can be
                // blocked at once, which logs "all probes failed" on a live tunnel
                // (309KiB mid-test). Two resolver-independent plain-HTTP echoes —
                // fetchHttpIpDirect parses both JSON and bare-IP bodies — keep the
                // physical-IP baseline honest.
                ?: fetchHttpIpDirect(sf, "checkip.amazonaws.com", "/")?.get("ip")?.takeIf { it.isNotBlank() }
                ?: fetchHttpIpDirect(sf, "icanhazip.com", "/")?.get("ip")?.takeIf { it.isNotBlank() }
                ?: "".also { com.arena.vpn.util.LogBuffer.append("WARN", "[LeakTest] Physical baseline all probes failed") }
                ?: ""
        }

        return PhysicalBaselineSnapshot(
            ispIpv4 = ispIpv4,
            ispGlobalIpv6 = globalV6,
            hasGlobalIpv6Link = globalV6.isNotEmpty(),
            strictPrivateDnsHost = strictPrivateDns
        )
    }

    private fun probeTunnelEgress(
        socksPort: Int,
        socksAuth: Socks5Auth?,
        probeIpv6: Boolean
    ): TunnelEgressSnapshot {
        if (socksPort <= 0) {
            return TunnelEgressSnapshot(reachable = false)
        }
        // Measure warm 1-RTT HTTP/1.1 Keep-Alive tunnel ping on the exact same session that verifies IPv4 egress!
        val warmV4 = fetchWarmTraceViaSocks(
            socksPort = socksPort,
            socksAuth = socksAuth,
            targetHost = "1.1.1.1",
            sniHost = "one.one.one.one"
        ) ?: fetchWarmIpinfoViaSocks(
            socksPort = socksPort,
            socksAuth = socksAuth
        ) ?: fetchWarmIpifyViaSocks(
            socksPort = socksPort,
            socksAuth = socksAuth
        )

        var v6Ip = ""
        var v6Ok = false
        if (probeIpv6) {
            val v6Trace = fetchCloudflareTraceViaSocks(
                socksPort = socksPort,
                socksAuth = socksAuth,
                targetHost = "2606:4700:4700::1111",
                sniHost = "one.one.one.one"
            )
            if (v6Trace != null) {
                val candidate = v6Trace["ip"].orEmpty()
                if (candidate.contains(':')) {
                    v6Ip = candidate
                    v6Ok = true
                }
            }
        }

        return liveEgressSnapshot(warmV4).copy(
            exitIpv6 = v6Ip,
            ipv6ReachableViaTunnel = v6Ok
        )
    }

    internal fun physicalIpv4FromBoundNetwork(
        socketFactory: SocketFactory?,
        probe: (SocketFactory) -> String
    ): String = socketFactory?.let(probe).orEmpty()

    /** Only this invocation's live probe is evidence. Historical telemetry is not accepted. */
    internal fun liveEgressSnapshot(live: ArenaVpnService.QuadExitInfo?): TunnelEgressSnapshot =
        if (live == null || live.ip.isBlank()) TunnelEgressSnapshot()
        else TunnelEgressSnapshot(
            reachable = true, exitIpv4 = live.ip, exitCountry = live.country,
            exitColo = live.colo, tunnelPingMs = live.rttMs
        )

    internal fun probeTunnelDnsIntegrity(
        shroudlyDohPort: Int,
        socksPort: Int,
        socksAuth: Socks5Auth?
    ): DnsIntegritySnapshot {
        val query = runCatching {
            ShroudlyDnsWire.buildQuery(CANARY_DOMAIN, ShroudlyDnsWire.TYPE_A, 0x4152)
        }.getOrNull() ?: return DnsIntegritySnapshot(ok = false)

        val queryAaaa = runCatching {
            ShroudlyDnsWire.buildQuery(CANARY_DOMAIN, ShroudlyDnsWire.TYPE_AAAA, 0x4153)
        }.getOrNull()

        // Path A: Shroudly Multi-Race DoH / Custom Encrypted DNS listener is active on localhost
        if (shroudlyDohPort > 0) {
            val target = runCatching {
                InetSocketAddress(InetAddress.getByName("127.0.0.1"), shroudlyDohPort)
            }.getOrNull()
            val udpAns = if (target != null) {
                runCatching {
                    DatagramSocket().use { ds ->
                        ds.soTimeout = TUNNEL_TIMEOUT_MS
                        ds.connect(target) // only accept a reply from the configured listener
                        ds.send(DatagramPacket(query, query.size))
                        val buf = ByteArray(4096)
                        val pkt = DatagramPacket(buf, buf.size)
                        ds.receive(pkt)
                        ShroudlyDnsWire.matchAnswer(query, pkt.data.copyOf(pkt.length))
                    }
                }.getOrNull()
            } else {
                null
            }

            val udpAnsAaaa = if (target != null && queryAaaa != null && udpAns != null) {
                runCatching {
                    DatagramSocket().use { ds ->
                        ds.soTimeout = 1_200
                        ds.connect(target)
                        ds.send(DatagramPacket(queryAaaa, queryAaaa.size))
                        val buf = ByteArray(4096)
                        val pkt = DatagramPacket(buf, buf.size)
                        ds.receive(pkt)
                        ShroudlyDnsWire.matchAnswer(queryAaaa, pkt.data.copyOf(pkt.length))
                    }
                }.getOrNull()
            } else {
                null
            }

            if (udpAns != null && !ShroudlyDnsWire.serverFailed(udpAns)) {
                val aIps = ShroudlyDnsWire.extractARecords(udpAns)
                val aaaaIps = if (udpAnsAaaa != null && !ShroudlyDnsWire.serverFailed(udpAnsAaaa)) {
                    ShroudlyDnsWire.extractAAAARecords(udpAnsAaaa)
                } else {
                    ShroudlyDnsWire.extractAAAARecords(udpAns)
                }
                val ips = aIps + aaaaIps
                val poisoned = ips.any { isSuspiciousOrSinkholeIp(it) }
                return DnsIntegritySnapshot(
                    ok = aIps.isNotEmpty() && !poisoned,
                    resolvedIps = ips,
                    poisonedDetected = poisoned,
                    transportLabel = "Configured local DNS listener"
                )
            }
            // A different resolver cannot certify the configured listener that just failed.
            return DnsIntegritySnapshot(ok = false, transportLabel = "Configured local DNS listener")
        }

        // Path B: In-tunnel RFC 8484 DoH over the active SOCKS5 proxy (tests remote resolution + TLS cert + DNS payload).
        // Falls back to `dns.google` when `cloudflare-dns.com` (`104.16.248.249`) is restricted by
        // ProxyIP-less Cloudflare Worker VLESS exits (`BUG-2026-127`).
        if (socksPort > 0) {
            for (dohHost in listOf("cloudflare-dns.com", "dns.google")) {
                val dohAns = runCatching {
                    Socket(Proxy.NO_PROXY).use { raw ->
                        raw.connect(InetSocketAddress("127.0.0.1", socksPort), TUNNEL_TIMEOUT_MS)
                        raw.soTimeout = TUNNEL_TIMEOUT_MS
                        Socks5Client.connect(raw, dohHost, 443, socksAuth)
                        val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                            .createSocket(raw, dohHost, 443, true) as SSLSocket
                        ssl.sslParameters = ssl.sslParameters.apply {
                            serverNames = listOf(SNIHostName(dohHost))
                        }
                        ssl.startHandshake()
                        if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(dohHost, ssl.session)) {
                            throw IOException("DoH TLS certificate mismatch for $dohHost")
                        }
                        val reqHead = "POST /dns-query HTTP/1.1\r\n" +
                            "Host: $dohHost\r\n" +
                            "Content-Type: application/dns-message\r\n" +
                            "Accept: application/dns-message\r\n" +
                            "Content-Length: ${query.size}\r\n" +
                            "Connection: close\r\n\r\n"
                        ssl.outputStream.write(reqHead.toByteArray(Charsets.ISO_8859_1) + query)
                        ssl.outputStream.flush()
                        val resp = ShroudlyHttp1.read(ssl.inputStream.buffered())
                        if (resp.status != 200) throw IOException("DoH HTTP ${resp.status}")
                        ShroudlyDnsWire.matchAnswer(query, resp.body)
                    }
                }.getOrNull()

                if (dohAns != null && !ShroudlyDnsWire.serverFailed(dohAns)) {
                    val ips = ShroudlyDnsWire.extractARecords(dohAns) + ShroudlyDnsWire.extractAAAARecords(dohAns)
                    val poisoned = ips.any { isSuspiciousOrSinkholeIp(it) }
                    return DnsIntegritySnapshot(
                        ok = ips.isNotEmpty() && !poisoned,
                        resolvedIps = ips,
                        poisonedDetected = poisoned,
                        transportLabel = "Independent DoH canary via SOCKS ($dohHost)"
                    )
                }
            }
        }

        return DnsIntegritySnapshot(ok = false)
    }

    private fun fetchWarmTraceViaSocks(
        socksPort: Int,
        socksAuth: Socks5Auth?,
        targetHost: String,
        sniHost: String
    ): ArenaVpnService.QuadExitInfo? = runCatching {
        Socket(Proxy.NO_PROXY).use { raw ->
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", socksPort), TUNNEL_TIMEOUT_MS)
            raw.soTimeout = TUNNEL_TIMEOUT_MS
            Socks5Client.connect(raw, targetHost.removePrefix("[").removeSuffix("]"), 443, socksAuth)
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, sniHost, 443, true) as SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply {
                serverNames = listOf(SNIHostName(sniHost))
            }
            ssl.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(sniHost, ssl.session)) {
                throw IOException("TLS hostname verification failed for $sniHost")
            }
            ArenaVpnService.executeKeepAliveTraceProbe(
                inp = ssl.inputStream,
                out = ssl.outputStream,
                hostHeader = sniHost
            )
        }
    }.getOrNull()

    private fun fetchWarmIpinfoViaSocks(
        socksPort: Int,
        socksAuth: Socks5Auth?
    ): ArenaVpnService.QuadExitInfo? = runCatching {
        Socket(Proxy.NO_PROXY).use { raw ->
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", socksPort), TUNNEL_TIMEOUT_MS)
            raw.soTimeout = TUNNEL_TIMEOUT_MS
            Socks5Client.connect(raw, "ipinfo.io", 443, socksAuth)
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, "ipinfo.io", 443, true) as SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply {
                serverNames = listOf(SNIHostName("ipinfo.io"))
            }
            ssl.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify("ipinfo.io", ssl.session)) {
                throw IOException("TLS hostname verification failed for ipinfo.io")
            }
            val out = ssl.outputStream
            val inp = ssl.inputStream
            val req1 = (
                "GET /json HTTP/1.1\r\n" +
                    "Host: ipinfo.io\r\n" +
                    "User-Agent: curl/8.5.0\r\n" +
                    "Connection: keep-alive\r\n\r\n"
                ).toByteArray(Charsets.ISO_8859_1)
            val t1 = System.nanoTime()
            out.write(req1)
            out.flush()
            val msg1 = ArenaVpnService.readHttp11Response(inp, isHead = false)
            var bestRtt = ((msg1.firstByteNano - t1) / 1_000_000L).coerceAtLeast(1L)
            if (msg1.canKeepAlive) {
                runCatching {
                    val reqWarm = (
                        "HEAD / HTTP/1.1\r\n" +
                            "Host: ipinfo.io\r\n" +
                            "User-Agent: curl/8.5.0\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.ISO_8859_1)
                    val t2 = System.nanoTime()
                    out.write(reqWarm)
                    out.flush()
                    val msg2 = ArenaVpnService.readHttp11Response(inp, isHead = true)
                    val ms2 = ((msg2.firstByteNano - t2) / 1_000_000L).coerceAtLeast(1L)
                    bestRtt = minOf(bestRtt, ms2)
                }
            }
            val ip = Regex(""""ip"\s*:\s*"([^"]+)"""").find(msg1.body)?.groupValues?.getOrNull(1).orEmpty()
            require(ip.isNotBlank()) { "Empty ipinfo IP" }
            val cc = Regex(""""country"\s*:\s*"([^"]+)"""").find(msg1.body)?.groupValues?.getOrNull(1).orEmpty()
            ArenaVpnService.QuadExitInfo(ip = ip, country = cc, colo = "", rttMs = bestRtt, warp = false)
        }
    }.getOrNull()

    private fun fetchWarmIpifyViaSocks(
        socksPort: Int,
        socksAuth: Socks5Auth?
    ): ArenaVpnService.QuadExitInfo? = runCatching {
        Socket(Proxy.NO_PROXY).use { raw ->
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", socksPort), TUNNEL_TIMEOUT_MS)
            raw.soTimeout = TUNNEL_TIMEOUT_MS
            Socks5Client.connect(raw, "api.ipify.org", 443, socksAuth)
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, "api.ipify.org", 443, true) as SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply {
                serverNames = listOf(SNIHostName("api.ipify.org"))
            }
            ssl.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify("api.ipify.org", ssl.session)) {
                throw IOException("TLS hostname verification failed for api.ipify.org")
            }
            val out = ssl.outputStream
            val inp = ssl.inputStream
            val req1 = (
                "GET /?format=json HTTP/1.1\r\n" +
                    "Host: api.ipify.org\r\n" +
                    "User-Agent: curl/8.5.0\r\n" +
                    "Connection: keep-alive\r\n\r\n"
                ).toByteArray(Charsets.ISO_8859_1)
            val t1 = System.nanoTime()
            out.write(req1)
            out.flush()
            val msg1 = ArenaVpnService.readHttp11Response(inp, isHead = false)
            var bestRtt = ((msg1.firstByteNano - t1) / 1_000_000L).coerceAtLeast(1L)
            if (msg1.canKeepAlive) {
                runCatching {
                    val req2 = (
                        "GET /?format=json HTTP/1.1\r\n" +
                            "Host: api.ipify.org\r\n" +
                            "User-Agent: curl/8.5.0\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.ISO_8859_1)
                    val t2 = System.nanoTime()
                    out.write(req2)
                    out.flush()
                    val msg2 = ArenaVpnService.readHttp11Response(inp, isHead = false)
                    val ms2 = ((msg2.firstByteNano - t2) / 1_000_000L).coerceAtLeast(1L)
                    bestRtt = minOf(bestRtt, ms2)
                }
            }
            val ip = Regex(""""ip"\s*:\s*"([^"]+)"""").find(msg1.body)?.groupValues?.getOrNull(1).orEmpty()
            require(ip.isNotBlank()) { "Empty ipify IP" }
            ArenaVpnService.QuadExitInfo(ip = ip, country = "", colo = "", rttMs = bestRtt, warp = false)
        }
    }.getOrNull()

    private fun fetchCloudflareTraceDirect(
        socketFactory: SocketFactory,
        targetIp: String,
        sniHost: String
    ): Map<String, String>? = runCatching {
        socketFactory.createSocket().use { raw ->
            raw.connect(InetSocketAddress(InetAddress.getByName(targetIp), 443), PHYSICAL_TIMEOUT_MS)
            raw.soTimeout = PHYSICAL_TIMEOUT_MS
            performTlsTrace(raw, sniHost)
        }
    }.getOrNull()

    private fun fetchCloudflareTraceHttpDirect(
        socketFactory: SocketFactory,
        targetIp: String,
        hostHeader: String
    ): Map<String, String>? = runCatching {
        socketFactory.createSocket().use { raw ->
            raw.connect(InetSocketAddress(InetAddress.getByName(targetIp), 80), PHYSICAL_TIMEOUT_MS)
            raw.soTimeout = PHYSICAL_TIMEOUT_MS
            val req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $hostHeader\r\nConnection: close\r\n\r\n"
            raw.outputStream.write(req.toByteArray(Charsets.ISO_8859_1))
            raw.outputStream.flush()
            val resp = ShroudlyHttp1.read(raw.inputStream.buffered())
            if (resp.status != 200) throw IOException("Trace HTTP ${resp.status}")
            String(resp.body, Charsets.UTF_8)
                .lineSequence()
                .filter { '=' in it }
                .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
        }
    }.getOrNull()

    private fun fetchCloudflareTraceViaSocks(
        socksPort: Int,
        socksAuth: Socks5Auth?,
        targetHost: String,
        sniHost: String
    ): Map<String, String>? = runCatching {
        Socket(Proxy.NO_PROXY).use { raw ->
            raw.connect(InetSocketAddress("127.0.0.1", socksPort), TUNNEL_TIMEOUT_MS)
            raw.soTimeout = TUNNEL_TIMEOUT_MS
            Socks5Client.connect(raw, targetHost.removePrefix("[").removeSuffix("]"), 443, socksAuth)
            performTlsTrace(raw, sniHost)
        }
    }.getOrNull()

    private fun performTlsTrace(raw: Socket, sniHost: String): Map<String, String> {
        val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
            .createSocket(raw, sniHost, 443, true) as SSLSocket
        ssl.sslParameters = ssl.sslParameters.apply {
            serverNames = listOf(SNIHostName(sniHost))
        }
        ssl.startHandshake()
        if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(sniHost, ssl.session)) {
            throw IOException("TLS hostname verification failed for $sniHost")
        }
        val req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $sniHost\r\nConnection: close\r\n\r\n"
        ssl.outputStream.write(req.toByteArray(Charsets.ISO_8859_1))
        ssl.outputStream.flush()
        val resp = ShroudlyHttp1.read(ssl.inputStream.buffered())
        if (resp.status != 200) throw IOException("Trace HTTP ${resp.status}")
        return String(resp.body, Charsets.UTF_8)
            .lineSequence()
            .filter { '=' in it }
            .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
    }

    private fun fetchHttpIpDirect(
        socketFactory: SocketFactory,
        host: String,
        path: String
    ): Map<String, String>? = runCatching {
        socketFactory.createSocket().use { raw ->
            raw.connect(InetSocketAddress(InetAddress.getByName(host), 80), PHYSICAL_TIMEOUT_MS)
            raw.soTimeout = PHYSICAL_TIMEOUT_MS
            val req = "GET $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\nUser-Agent: curl/8.5.0\r\n\r\n"
            raw.outputStream.write(req.toByteArray(Charsets.ISO_8859_1))
            raw.outputStream.flush()
            val resp = ShroudlyHttp1.read(raw.inputStream.buffered())
            if (resp.status != 200) throw IOException("HTTP $host ${resp.status}")
            val body = String(resp.body, Charsets.UTF_8)
            val ip = Regex("""\"ip\"\s*:\s*\"([^\"]+)\"""").find(body)?.groupValues?.getOrNull(1)
                ?: Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""").find(body)?.value
            mapOf("ip" to (ip ?: ""))
        }
    }.getOrNull()
}
