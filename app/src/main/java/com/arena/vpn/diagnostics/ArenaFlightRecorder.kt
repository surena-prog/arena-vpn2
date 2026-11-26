package com.arena.vpn.diagnostics

import com.arena.vpn.model.*
import java.util.concurrent.atomic.AtomicLong

/**
 * Bilingual issue categories for the 1-tap Smart Bug Report sheet (`Flight-Recorder Diagnostics v2`).
 */
enum class BugIssueCategory(
    val code: String,
    val labelFa: String,
    val labelEn: String
) {
    CANNOT_CONNECT(
        code = "cannot_connect",
        labelFa = "وصل نمی‌شود / خطای اتصال",
        labelEn = "Cannot connect"
    ),
    CONNECTED_NO_SITES(
        code = "connected_no_sites",
        labelFa = "وصل است ولی سایتی باز نمی‌شود",
        labelEn = "Connected, no sites load"
    ),
    YOUTUBE_INSTAGRAM(
        code = "youtube_instagram",
        labelFa = "مشکل یوتیوب / اینستاگرام",
        labelEn = "YouTube / Instagram issue"
    ),
    DROPS_OR_SLOW(
        code = "drops_or_slow",
        labelFa = "قطعی مکرر یا کندی سرعت",
        labelEn = "Frequent drops or slow"
    ),
    CRASH_OR_UI(
        code = "crash_or_ui",
        labelFa = "کرش، هنگ یا مشکل ظاهری",
        labelEn = "Crash, freeze or UI bug"
    ),
    OTHER(
        code = "other",
        labelFa = "سایر موارد",
        labelEn = "Other issue"
    );

    fun label(lang: AppLanguage): String =
        if (lang == AppLanguage.PERSIAN) labelFa else labelEn
}

/**
 * Zero-disk-I/O, bounded (`<= 350` entries, `< 80 KB` RAM) Flight-Recorder ring buffer (`docs/22` Part 2).
 *
 * Captures privacy-safe UI action breadcrumbs (`[UI-ACT]`), settings diffs (`[CFG-DIFF]`), and
 * Smart Network Sense verdicts (`[SENSE]`) entirely in memory with `< 2 microseconds` per event
 * and `500ms` keystroke/rapid-tap coalescing.
 * Pure JVM Kotlin (zero Android dependencies) so 100% of behavior is covered by JUnit tests.
 */
object ArenaFlightRecorder {

    const val MAX_BREADCRUMBS: Int = 350
    const val COALESCE_WINDOW_MS: Long = 500L
    private const val MAX_ENTRY_CHARS: Int = 240

    private val seqGen = AtomicLong(1_000_000L)
    private val ring = ArrayDeque<CoreLogItem>(MAX_BREADCRUMBS)

    @Synchronized
    fun appendRaw(
        level: String,
        message: String,
        nowMs: Long = System.currentTimeMillis()
    ) {
        val clean = message.replace('\n', ' ').replace('\r', ' ').trim().take(MAX_ENTRY_CHARS)
        if (clean.isEmpty()) return

        for (idx in (ring.size - 1) downTo 0) {
            val prev = ring[idx]
            if (nowMs < prev.tsMs || (nowMs - prev.tsMs) > COALESCE_WINDOW_MS) {
                break
            }
            // Coalesce identical rapid UI taps within 500ms
            if (clean.startsWith("[UI-ACT] ") && prev.message == clean) {
                ring.removeAt(idx)
                ring.addLast(prev.copy(seq = seqGen.incrementAndGet(), tsMs = nowMs))
                return
            }
            // Coalesce rapid consecutive [CFG-DIFF] edits to the exact same field (e.g. typing "1400"),
            // even when the initial update also flipped a companion pin field in the same batch!
            if (clean.startsWith("[CFG-DIFF] ") && prev.message.startsWith("[CFG-DIFF] ")) {
                val fieldNew = clean.substringAfter("[CFG-DIFF] ").substringBefore(": ", "")
                val fieldOld = prev.message.substringAfter("[CFG-DIFF] ").substringBefore(": ", "")
                if (fieldNew.isNotEmpty() && fieldNew == fieldOld) {
                    val originalFrom = prev.message.substringAfter(": ").substringBefore(" -> ")
                    val latestTail = clean.substringAfter(" -> ")
                    val merged = "[CFG-DIFF] $fieldNew: $originalFrom -> $latestTail".take(MAX_ENTRY_CHARS)
                    ring.removeAt(idx)
                    ring.addLast(
                        CoreLogItem(
                            seq = seqGen.incrementAndGet(),
                            tsMs = nowMs,
                            level = level,
                            message = merged
                        )
                    )
                    return
                }
            }
        }

        if (ring.size >= MAX_BREADCRUMBS) {
            ring.removeFirst()
        }
        ring.addLast(
            CoreLogItem(
                seq = seqGen.incrementAndGet(),
                tsMs = nowMs,
                level = level,
                message = clean
            )
        )
    }

    fun recordUiAction(
        screen: String,
        action: String,
        detail: String = "",
        nowMs: Long = System.currentTimeMillis()
    ) {
        val cleanScreen = screen.trim().ifEmpty { "App" }
        val cleanAction = action.trim().ifEmpty { "Tap" }
        val suffix = detail.trim().takeIf { it.isNotEmpty() }?.let { " $it" }.orEmpty()
        appendRaw(
            level = "INFO",
            message = "[UI-ACT] screen=$cleanScreen action=$cleanAction$suffix",
            nowMs = nowMs
        )
    }

    fun recordSettingsDiff(
        oldSettings: GlobalSettings,
        newSettings: GlobalSettings,
        actor: String = "User",
        nowMs: Long = System.currentTimeMillis()
    ): Int {
        val diffs = computeSafeSettingsDiffs(oldSettings, newSettings, actor)
        for (line in diffs) {
            appendRaw(level = "INFO", message = line, nowMs = nowMs)
        }
        return diffs.size
    }

    @Volatile
    private var lastSenseSnapshot: NetworkSenseSnapshot? = null

    fun recordSenseVerdict(
        sense: NetworkSenseSnapshot,
        nowMs: Long = System.currentTimeMillis()
    ) {
        val v6State = when {
            sense.ipv6WireReachable -> "${sense.ipv6RttMs}ms"
            sense.ipv6PhantomDetected -> "PHANTOM_RA"
            sense.runtimeDowngradedIpv6 -> "DOWNGRADED"
            else -> "off"
        }
        appendRaw(
            level = "INFO",
            message = "[SENSE] id=${DiagnosticsLogIds.SENSE_RESULT} wifi=${sense.isWifi} hotspot=${sense.isHotspotLikely} " +
                "v4=${if (sense.ipv4Reachable) "${sense.ipv4RttMs}ms" else "down"} " +
                "v6=$v6State quic=${sense.quicUdp443Open} -> " +
                "ip=${sense.ipVerdict.name} quicPol=${sense.quicVerdict.name} " +
                "mtu=${sense.recommendedTunMtu} cpeGuard=${sense.routerVerdict == SenseRouterVerdict.CPE_GUARD_ON} " +
                "gwRtt=${sense.gatewayRttMs}ms",
            nowMs = nowMs
        )
        val prev = lastSenseSnapshot
        if (prev != null) {
            if (prev.routerVerdict != sense.routerVerdict) {
                appendRaw(
                    level = "WARN",
                    message = "[SENSE] id=${DiagnosticsLogIds.SENSE_CHANGE} guard ${prev.routerVerdict.name} -> ${sense.routerVerdict.name} gwRtt ${prev.gatewayRttMs}ms->${sense.gatewayRttMs}ms mtu ${prev.recommendedTunMtu}->${sense.recommendedTunMtu}",
                    nowMs = nowMs
                )
                // Newly entered CPE guard needs distinct alert with its own counter
                if (prev.routerVerdict != SenseRouterVerdict.CPE_GUARD_ON && sense.routerVerdict == SenseRouterVerdict.CPE_GUARD_ON) {
                    recordCpeGuardOn(gwRttMs = sense.gatewayRttMs, reason = "guard DIRECT_LINK->CPE_GUARD_ON gwRtt ${sense.gatewayRttMs}ms", nowMs = nowMs)
                }
            }
            // Gateway fingerprint changed (e.g., DHCP lease rotated, tether gateway swap) — not a full reboot but worth tracking
            if (prev.gatewayIpv4.isNotBlank() && sense.gatewayIpv4.isNotBlank() && prev.gatewayIpv4 != sense.gatewayIpv4) {
                recordModemFingerprintChanged(
                    oldFp = prev.gatewayIpv4,
                    newFp = sense.gatewayIpv4,
                    reason = "gateway ${prev.gatewayIpv4}->${sense.gatewayIpv4}",
                    nowMs = nowMs
                )
            }
            if (prev.recommendedTunMtu != sense.recommendedTunMtu && prev.isWifi && sense.isWifi) {
                val mtuDelta = sense.recommendedTunMtu - prev.recommendedTunMtu
                if (kotlin.math.abs(mtuDelta) >= 100) {
                    recordModemRebootSuspected(
                        oldGateway = prev.gatewayIpv4.ifBlank { "unknown" },
                        newGateway = sense.gatewayIpv4.ifBlank { "unknown" },
                        oldMtu = prev.recommendedTunMtu,
                        newMtu = sense.recommendedTunMtu,
                        reason = "mtu jump ${prev.recommendedTunMtu}->${sense.recommendedTunMtu}",
                        nowMs = nowMs
                    )
                }
            }
        }
        lastSenseSnapshot = sense
    }

    fun recordCpeGuardCapped(
        originalCandidates: Int,
        cappedCandidates: Int,
        concurrency: Int,
        budgetMs: Long,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordCpeGuardActivation()
        appendRaw(
            level = "WARN",
            message = "[CPE] id=${DiagnosticsLogIds.CPE_GUARD_CAPPED} origCand=$originalCandidates capped=$cappedCandidates conc=$concurrency budget=${budgetMs}ms breather=1200ms",
            nowMs = nowMs
        )
    }

    fun recordModemRebootSuspected(
        oldGateway: String,
        newGateway: String,
        oldMtu: Int,
        newMtu: Int,
        reason: String,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordModemReboot()
        appendRaw(
            level = "WARN",
            message = "[MODEM] id=${DiagnosticsLogIds.MODEM_REBOOT_SUSPECTED} oldGw=$oldGateway newGw=$newGateway oldMtu=$oldMtu newMtu=$newMtu reason=$reason",
            nowMs = nowMs
        )
    }

    fun recordGatewayTimeout(
        gateway: String,
        rttMs: Long,
        consecutiveFails: Int,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordGatewayTimeout()
        appendRaw(
            level = "WARN",
            message = "[GATEWAY] id=${DiagnosticsLogIds.GATEWAY_TIMEOUT} gw=$gateway rtt=${rttMs}ms fails=$consecutiveFails",
            nowMs = nowMs
        )
    }

    fun recordScreenOnProbe(
        gen: Long,
        result: String,
        rttMs: Long = 0L,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordScreenOnProbe()
        appendRaw(
            level = "INFO",
            message = "[STANDBY] id=${DiagnosticsLogIds.SCREEN_ON_PROBE} gen=$gen result=$result rtt=${rttMs}ms",
            nowMs = nowMs
        )
    }

    fun recordStaggeredRace(
        primary: String,
        backup: String?,
        winner: String,
        staggerMs: Long,
        guardActive: Boolean,
        nowMs: Long = System.currentTimeMillis()
    ) {
        appendRaw(
            level = "DEBUG",
            message = "[VLESS] id=${DiagnosticsLogIds.VLESS_STAGGERED_RACE} primary=$primary backup=${backup ?: "none"} winner=$winner stagger=${staggerMs}ms guard=$guardActive",
            nowMs = nowMs
        )
    }


    fun recordDpiFingerprint(
        fingerprint: DpiFingerprint,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordDpiFingerprint()
        // Scope prefix only — never full hash
        val prefix = if (fingerprint.scopeHash == "*") "*" else fingerprint.scopeHash.take(4)
        appendRaw(
            level = "INFO",
            message = "[DPI] id=${DiagnosticsLogIds.DPI_FINGERPRINT} scope=$prefix ${fingerprint.toCompactLog().substringAfter("fp ")} sniCats=${fingerprint.sniBlockedCategories.joinToString(",")} capCats=${fingerprint.byteCapHostCategories.joinToString(",")} wins=${fingerprint.strategyWins.entries.joinToString(",") { "${it.key}:${it.value}" }.take(80)}",
            nowMs = nowMs
        )
    }

    fun recordDpiFingerprintMerge(
        merged: DpiFingerprint,
        sourceCount: Int = 2,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordDpiFingerprintMerge()
        val prefix = if (merged.scopeHash == "*") "*" else merged.scopeHash.take(4)
        appendRaw(
            level = "INFO",
            message = "[DPI] id=${DiagnosticsLogIds.DPI_FINGERPRINT_MERGED} scope=$prefix sources=$sourceCount ${merged.toCompactLog().substringAfter("fp ")}",
            nowMs = nowMs
        )
    }

    fun recordTunEvent(
        eventId: String,
        tunSig: String = "",
        mtu: Int = 0,
        details: String = "",
        level: String = "INFO",
        nowMs: Long = System.currentTimeMillis()
    ) {
        when (eventId) {
            DiagnosticsLogIds.TUN_CREATE -> HealthPing.recordTunCreate()
            DiagnosticsLogIds.TUN_CLOSE -> HealthPing.recordTunClose()
            DiagnosticsLogIds.TUN_UPDATE_MTU -> HealthPing.recordTunMtuUpdate()
            DiagnosticsLogIds.FDSAN_GUARD -> HealthPing.recordFdsanGuard()
        }
        val extra = if (details.isNotBlank()) " $details" else ""
        appendRaw(
            level = level,
            message = "[TUN] id=$eventId mtu=$mtu sig=${tunSig.take(8)}${if (tunSig.length > 8) "…" else ""}$extra",
            nowMs = nowMs
        )
    }

    fun recordGephPow(
        pct: Int,
        difficulty: Int,
        elapsedSec: Long,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordGephPowMilestone()
        appendRaw(
            level = "INFO",
            message = "[GEPH] id=${DiagnosticsLogIds.GEPH_POW_PROGRESS} pct=$pct% diff=$difficulty elapsed=${elapsedSec}s",
            nowMs = nowMs
        )
    }

    fun recordGephFrontingRace(
        winnerHost: String,
        tried: Int = 0,
        rttMs: Long = 0L,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordGephFrontingRace()
        appendRaw(
            level = "INFO",
            message = "[GEPH] id=${DiagnosticsLogIds.GEPH_FRONTING_RACE} winner=${winnerHost.take(24)} tried=$tried rtt=${rttMs}ms",
            nowMs = nowMs
        )
    }

    fun recordGephTokenMint(
        tokenAgeHours: Long = 0L,
        detail: String = "",
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordGephTokenMint()
        val extra = if (detail.isNotBlank()) " $detail" else ""
        appendRaw(
            level = "INFO",
            message = "[GEPH] id=${DiagnosticsLogIds.GEPH_TOKEN_MINT} age=${tokenAgeHours}h$extra",
            nowMs = nowMs
        )
    }

    fun recordCpeGuardOn(
        gwRttMs: Long,
        reason: String = "",
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordCpeGuardActivation()
        appendRaw(
            level = "WARN",
            message = "[CPE] id=${DiagnosticsLogIds.CPE_GUARD_ON} gwRtt=${gwRttMs}ms ${reason.take(60)}".trim(),
            nowMs = nowMs
        )
    }

    fun recordModemFingerprintChanged(
        oldFp: String,
        newFp: String,
        reason: String,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordModemFingerprintChanged()
        appendRaw(
            level = "WARN",
            message = "[MODEM] id=${DiagnosticsLogIds.MODEM_FINGERPRINT_CHANGED} oldFp=${oldFp.take(8)} newFp=${newFp.take(8)} reason=$reason",
            nowMs = nowMs
        )
    }

    fun recordTurboGuard(
        origCandidates: Int,
        cappedCandidates: Int,
        concurrency: Int,
        budgetMs: Long,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordTurboGuard()
        appendRaw(
            level = "WARN",
            message = "[TURBO] id=${DiagnosticsLogIds.TURBO_GUARD} orig=$origCandidates capped=$cappedCandidates conc=$concurrency budget=${budgetMs}ms",
            nowMs = nowMs
        )
        // Alias for legacy tracker: same event counted once, second ID for 1:1 doc mapping
        appendRaw(
            level = "WARN",
            message = "[TURBO] id=${DiagnosticsLogIds.TURBO_CANDIDATES_CAPPED} orig=$origCandidates capped=$cappedCandidates conc=$concurrency budget=${budgetMs}ms",
            nowMs = nowMs
        )
    }

    fun recordVlessScannerWave2(
        wave1Hits: Int,
        wave2Hits: Int,
        wave2Capped: Boolean = false,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordVlessScannerWave2()
        appendRaw(
            level = "INFO",
            message = "[VLESS] id=${DiagnosticsLogIds.VLESS_SCANNER_WAVE2} wave1=$wave1Hits wave2=$wave2Hits capped=$wave2Capped",
            nowMs = nowMs
        )
    }

    fun recordStandbyTransition(
        entering: Boolean,
        source: String = "screen",
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordStandbyTransition()
        val id = if (entering) DiagnosticsLogIds.STANDBY_ENTER else DiagnosticsLogIds.STANDBY_EXIT
        val lvl = if (entering) "INFO" else "INFO"
        appendRaw(
            level = lvl,
            message = "[STANDBY] id=$id entering=$entering src=$source",
            nowMs = nowMs
        )
    }

    fun recordScreenOnProbeResult(
        gen: Long,
        ok: Boolean,
        rttMs: Long = 0L,
        detail: String = "",
        nowMs: Long = System.currentTimeMillis()
    ) {
        val extra = if (detail.isNotBlank()) " $detail" else ""
        appendRaw(
            level = if (ok) "INFO" else "WARN",
            message = "[STANDBY] id=${DiagnosticsLogIds.SCREEN_ON_PROBE_RESULT} gen=$gen ok=$ok rtt=${rttMs}ms$extra",
            nowMs = nowMs
        )
    }

    fun recordVlessWarmDrain(
        reason: String,
        sizeBefore: Int = 0,
        sizeAfter: Int = 0,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordVlessWarmDrain()
        appendRaw(
            level = "INFO",
            message = "[VLESS-WARM] id=${DiagnosticsLogIds.VLESS_WARM_DRAIN} reason=$reason size=$sizeBefore->$sizeAfter",
            nowMs = nowMs
        )
    }

    fun recordVlessWarmReplenish(
        added: Int,
        target: Int,
        nowMs: Long = System.currentTimeMillis()
    ) {
        HealthPing.recordVlessWarmReplenish()
        appendRaw(
            level = "DEBUG",
            message = "[VLESS-WARM] id=${DiagnosticsLogIds.VLESS_WARM_REPLENISH} added=$added target=$target",
            nowMs = nowMs
        )
    }

    fun recordHealthSummary(nowMs: Long = System.currentTimeMillis()) {
        val snap = HealthPing.snapshot()
        appendRaw(
            level = "INFO",
            message = "[HEALTH] id=${DiagnosticsLogIds.HEALTH_SUMMARY} ${HealthPing.formatForLog(snap)}",
            nowMs = nowMs
        )
    }

    @Synchronized
    fun snapshot(): List<CoreLogItem> = ring.toList()

    @Synchronized
    fun clear() {
        ring.clear()
    }

    /**
     * Computes privacy-safe `[CFG-DIFF]` lines between two [GlobalSettings] snapshots.
     *
     * Strictly excludes personal URIs (`vlessLabUri`, `vlessSavedProfiles`), server addresses,
     * custom clean IPs, custom DNS hostnames, custom domain allowlists, and package names.
     */
    fun computeSafeSettingsDiffs(
        oldS: GlobalSettings,
        newS: GlobalSettings,
        actor: String = "User"
    ): List<String> {
        if (oldS == newS) return emptyList()
        val out = ArrayList<String>(8)
        val cleanActor = actor.trim().ifEmpty { "User" }

        fun <T> check(name: String, a: T, b: T) {
            if (a != b) {
                out.add("[CFG-DIFF] $name: $a -> $b (by=$cleanActor)")
            }
        }

        check("engineMode", oldS.engineMode, newS.engineMode)
        check("vpnMode", oldS.vpnMode, newS.vpnMode)
        check("tunMtu", oldS.tunMtu, newS.tunMtu)
        check("enableIpv6Tun", oldS.enableIpv6Tun, newS.enableIpv6Tun)
        check("fakeDnsEnabled", oldS.fakeDnsEnabled, newS.fakeDnsEnabled)
        check("optimizeStreamingQuality", oldS.optimizeStreamingQuality, newS.optimizeStreamingQuality)
        check("splitTunnelMode", oldS.splitTunnelMode, newS.splitTunnelMode)
        check("selectedAppsCount", oldS.selectedApps.size, newS.selectedApps.size)
        check("allowLanShare", oldS.allowLanShare, newS.allowLanShare)
        check("httpProxyEnabled", oldS.httpProxyEnabled, newS.httpProxyEnabled)

        // Smart Network Sense & Manual Pins
        check("smartNetworkSenseEnabled", oldS.smartNetworkSenseEnabled, newS.smartNetworkSenseEnabled)
        check("globalIpFamilyPolicy", oldS.globalIpFamilyPolicy, newS.globalIpFamilyPolicy)
        check("quicSensePolicy", oldS.quicSensePolicy, newS.quicSensePolicy)
        check("mtuSensePolicy", oldS.mtuSensePolicy, newS.mtuSensePolicy)
        check("routerSafeSensePolicy", oldS.routerSafeSensePolicy, newS.routerSafeSensePolicy)
        check("carrierSensePolicy", oldS.carrierSensePolicy, newS.carrierSensePolicy)
        check("shroudlyIpv4Pin", oldS.shroudlyIpv4Pin, newS.shroudlyIpv4Pin)
        check("vlessIpv6Pin", oldS.vlessIpv6Pin, newS.vlessIpv6Pin)
        check("tunIpv6Pin", oldS.tunIpv6Pin, newS.tunIpv6Pin)

        // Automation & Resilience
        check("autoPilotEnabled", oldS.autoPilotEnabled, newS.autoPilotEnabled)
        check("preConnectCensorshipProbe", oldS.preConnectCensorshipProbe, newS.preConnectCensorshipProbe)
        check("perIspCacheEnabled", oldS.perIspCacheEnabled, newS.perIspCacheEnabled)
        check("deadTunnelWatchdog", oldS.deadTunnelWatchdog, newS.deadTunnelWatchdog)
        check("autoLeakTestOnConnect", oldS.autoLeakTestOnConnect, newS.autoLeakTestOnConnect)
        check("wifiModemGuard", oldS.wifiModemGuard, newS.wifiModemGuard)

        // Shroudly C11 Engine
        check("shroudlyStrategy", oldS.shroudlyStrategy, newS.shroudlyStrategy)
        check("shroudlyCustomSpecSet", oldS.shroudlyCustomStrategySpec.isNotBlank(), newS.shroudlyCustomStrategySpec.isNotBlank())
        check("shroudlyChainMode", oldS.shroudlyChainMode, newS.shroudlyChainMode)
        check("shroudlyFallbackAction", oldS.shroudlyFallbackAction, newS.shroudlyFallbackAction)
        check("shroudlyDropQuic", oldS.shroudlyDropQuic, newS.shroudlyDropQuic)
        check("shroudlySmartQuic", oldS.shroudlySmartQuic, newS.shroudlySmartQuic)
        check("shroudlyUdpDesync", oldS.shroudlyUdpDesync, newS.shroudlyUdpDesync)
        check("shroudlyUdpFakeTtl", oldS.shroudlyUdpFakeTtl, newS.shroudlyUdpFakeTtl)
        check("shroudlyUdpFakeRepeats", oldS.shroudlyUdpFakeRepeats, newS.shroudlyUdpFakeRepeats)
        check("shroudlyFakeTtl", oldS.shroudlyFakeTtl, newS.shroudlyFakeTtl)
        check("shroudlyBlockCheckPack", oldS.shroudlyBlockCheckPack, newS.shroudlyBlockCheckPack)
        check("shroudlyBypassDomesticIr", oldS.shroudlyBypassDomesticIr, newS.shroudlyBypassDomesticIr)
        check("shroudlyIpv4Only", oldS.shroudlyIpv4Only, newS.shroudlyIpv4Only)
        check("shroudlyDetectIpBlocks", oldS.shroudlyDetectIpBlocks, newS.shroudlyDetectIpBlocks)
        check("shroudlyAutoFallbackToAether", oldS.shroudlyAutoFallbackToAether, newS.shroudlyAutoFallbackToAether)
        check("shroudlyDnsMode", oldS.shroudlyDnsMode, newS.shroudlyDnsMode)
        check("shroudlyDnsStrict", oldS.shroudlyDnsStrict, newS.shroudlyDnsStrict)
        check("shroudlyAdBlockEnabled", oldS.shroudlyAdBlockEnabled, newS.shroudlyAdBlockEnabled)

        // VLESS / JVLESS Engine
        check("vlessConnectionMode", oldS.vlessConnectionMode, newS.vlessConnectionMode)
        check("vlessScanPolicy", oldS.vlessScanPolicy, newS.vlessScanPolicy)
        check("vlessScanPoolScope", oldS.vlessScanPoolScope, newS.vlessScanPoolScope)
        check("vlessScanMultiPort", oldS.vlessScanMultiPort, newS.vlessScanMultiPort)
        check("vlessCloudFeedEnabled", oldS.vlessCloudFeedEnabled, newS.vlessCloudFeedEnabled)
        check("vlessLabAetherHop", oldS.vlessLabAetherHop, newS.vlessLabAetherHop)
        check("vlessLabAutoFallbackAether", oldS.vlessLabAutoFallbackAether, newS.vlessLabAutoFallbackAether)
        check("vlessWarmPoolEnabled", oldS.vlessWarmPoolEnabled, newS.vlessWarmPoolEnabled)
        check("vlessWsObfsPaddingEnabled", oldS.vlessWsObfsPaddingEnabled, newS.vlessWsObfsPaddingEnabled)
        check("vlessStaggeredRaceEnabled", oldS.vlessStaggeredRaceEnabled, newS.vlessStaggeredRaceEnabled)
        check("vlessPreferIpv6", oldS.vlessPreferIpv6, newS.vlessPreferIpv6)
        check("vlessPersistentUdpEnabled", oldS.vlessPersistentUdpEnabled, newS.vlessPersistentUdpEnabled)

        // System & Logging
        check("perfProfile", oldS.perfProfile, newS.perfProfile)
        check("logLevel", oldS.logLevel, newS.logLevel)
        check("language", oldS.language, newS.language)

        return out
    }

    /**
     * Builds a complete, zero-PII snapshot of effective configuration flags for `buildReportV2`.
     */
    fun buildEffectiveConfigSnapshot(
        settings: GlobalSettings,
        activeProfile: ArenaProfile? = null,
        privateDnsActive: Boolean = false,
        batteryUnrestricted: Boolean = false
    ): Map<String, String> = linkedMapOf<String, String>().apply {
        put("engine_mode", settings.engineMode.name)
        put("vpn_mode", settings.vpnMode.name)
        put("smart_sense_enabled", settings.smartNetworkSenseEnabled.toString())
        put("ip_family_policy", settings.globalIpFamilyPolicy.name)
        put("quic_sense_policy", settings.quicSensePolicy.name)
        put("mtu_sense_policy", settings.mtuSensePolicy.name)
        put("router_safe_policy", settings.routerSafeSensePolicy.name)
        put("carrier_sense_policy", settings.carrierSensePolicy.name)
        put("pins_shroudly_v4_vless_v6_tun_v6", "${settings.shroudlyIpv4Pin.name}/${settings.vlessIpv6Pin.name}/${settings.tunIpv6Pin.name}")
        put("tun_mtu", settings.tunMtu.toString())
        put("tun_ipv6", settings.enableIpv6Tun.toString())
        put("fake_dns", settings.fakeDnsEnabled.toString())
        put("hd_stream_boost", settings.optimizeStreamingQuality.toString())
        put("split_tunnel", "${settings.splitTunnelMode.name}(apps=${settings.selectedApps.size})")
        put("autopilot_watchdog_wifi_guard", "${settings.autoPilotEnabled}/${settings.deadTunnelWatchdog}/${settings.wifiModemGuard}")
        put("shroudly_strategy", settings.shroudlyStrategy.name)
        put("shroudly_custom_spec_active", settings.shroudlyCustomStrategySpec.isNotBlank().toString())
        put("shroudly_chain_mode", settings.shroudlyChainMode.name)
        put("shroudly_quic_drop_smart", "${settings.shroudlyDropQuic}/${settings.shroudlySmartQuic}")
        put("shroudly_udp_desync_ttl_rep", "${settings.shroudlyUdpDesync}/${settings.shroudlyUdpFakeTtl}/${settings.shroudlyUdpFakeRepeats}")
        put("shroudly_ipv4_only", settings.shroudlyIpv4Only.toString())
        put("shroudly_dns_mode", "${settings.shroudlyDnsMode.name}(strict=${settings.shroudlyDnsStrict})")
        put("shroudly_ir_bypass_adblock", "${settings.shroudlyBypassDomesticIr}/${settings.shroudlyAdBlockEnabled}")
        put("vless_mode", settings.effectiveVlessConnectionMode().name)
        put("vless_prefer_ipv6", settings.vlessPreferIpv6.toString())
        put("vless_scan_policy_scope", "${settings.vlessScanPolicy.name}/${settings.vlessScanPoolScope.name}(mp=${settings.vlessScanMultiPort})")
        put("vless_warm_obfs_race_udpv2", "${settings.vlessWarmPoolEnabled}/${settings.vlessWsObfsPaddingEnabled}/${settings.vlessStaggeredRaceEnabled}/${settings.vlessPersistentUdpEnabled}")
        put("vless_saved_profiles_count", settings.vlessSavedProfiles.size.toString())
        put("android_private_dns_strict", privateDnsActive.toString())
        put("battery_unrestricted", batteryUnrestricted.toString())
        if (activeProfile != null) {
            put("aether_protocol", activeProfile.protocol.name)
            put("aether_scan_ip_noize", "${activeProfile.scanMode.name}/${activeProfile.ipStack.name}/${activeProfile.noizeProfile.name}")
            put("aether_fragment_ech_tls", "${activeProfile.fragmentEnabled}/${activeProfile.echMode.name}/${activeProfile.tlsPreset.name}")
            put("aether_chains_tor_psi_geph", "${activeProfile.torChainMode.name}/${activeProfile.psiphonChainMode.name}/${activeProfile.gephChainMode.name}(gephTcp=${activeProfile.gephForceTcpBridges})")
            put("aether_shroudly_front", activeProfile.useShroudlyFrontEnd.toString())
        }
    }
}
