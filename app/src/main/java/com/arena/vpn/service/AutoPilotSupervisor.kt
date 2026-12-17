package com.arena.vpn.service

import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.*
import com.arena.vpn.util.LogBuffer
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlinx.serialization.json.*
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.contentOrNull

/**
 * Phase 1 (P1-01, P1-02, P1-04): Smart Anti-Censorship Auto-Pilot Planner & Silent Blackhole Watchdog.
 *
 * Pure, deterministic planning & state-tracking logic kept free of Android Context dependencies
 * so every censorship scenario and watchdog transition can be unit-tested deterministically.
 */
object AutoPilotSupervisor {

    /** Rust Turbo scans can run for 45s; reserve 15s for connection/data-plane promotion. */
    private const val TURBO_STEP_BUDGET_MS = 60_000L
    private const val DIAGNOSIS_TTL_MS = 600_000L

    internal fun isDiagnosisFresh(diagnosis: NetworkDiagnosisResult?, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (diagnosis == null || diagnosis.diagnosedAtEpochMs <= 0L) return false
        val age = nowMs - diagnosis.diagnosedAtEpochMs
        return age in 0L until DIAGNOSIS_TTL_MS
    }

    data class CascadeStep(
        val id: String,
        val titleFa: String,
        val titleEn: String,
        val candidateProfile: ArenaProfile,
        val connectBudgetMs: Long,
        val cachedEndpointUsed: String = ""
    ) {
        fun label(lang: AppLanguage): String = if (lang == AppLanguage.PERSIAN) titleFa else titleEn
    }

    /** A bound overlay listener may be held but not served while Tor/Psiphon bootstraps. */
    fun socksGreetingAnswered(port: Int, timeoutMs: Int = 700): Boolean {
        if (port !in 1..65535 || timeoutMs <= 0) return false
        return runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
                socket.soTimeout = timeoutMs
                socket.getOutputStream().write(byteArrayOf(5, 1, 0))
                val input = socket.getInputStream()
                input.read() == 5 && input.read() == 0
            }
        }.getOrDefault(false)
    }

    private fun JsonObject.booleanField(key: String): Boolean? =
        (this[key] as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull

    fun parseDiagnosisJson(
        rawJson: String,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkDiagnosisResult? {
        val obj = runCatching { Json.parseToJsonElement(rawJson).jsonObject }.getOrNull() ?: return null
        val ok = obj.booleanField("ok") ?: false
        if (!ok) return null

        // `ok` means the native job answered, not that both reachability fields were measured.
        // Missing/invalid booleans must never turn into `false` and enter the blackout ladder.
        val udpOk = obj.booleanField("udp_quic_reachable") ?: return null
        val udpRtt = obj["udp_rtt_ms"]?.jsonPrimitive?.longOrNull ?: 0L
        val udpPeer = obj["best_udp_peer"]?.jsonPrimitive?.contentOrNull.orEmpty()

        val tcpOk = obj.booleanField("tcp_tls_fragment_reachable") ?: return null
        val tcpRtt = obj["tcp_rtt_ms"]?.jsonPrimitive?.longOrNull ?: 0L
        val tcpPeer = obj["best_tcp_peer"]?.jsonPrimitive?.contentOrNull.orEmpty()

        // Older payloads may omit this aggregate field. UDP/TCP are independent probes, not
        // proof of a Cloudflare blackout when that aggregate was never measured. Keep the
        // ladder conservative; an explicit false still triggers the normal rescue path.
        val cfOk = if (obj.containsKey("cloudflare_edge_reachable")) {
            obj.booleanField("cloudflare_edge_reachable") ?: return null
        } else true
        val dnsPoisoned = obj.booleanField("dns_poisoned") ?: false
        val elapsed = obj["elapsed_ms"]?.jsonPrimitive?.longOrNull ?: 0L

        // Absent in a diagnosis recorded by an older build: UNKNOWN/SKIPPED are the
        // honest readings, and both render as "not measured" rather than as health.
        val dpiScope = when (obj["dpi_scope"]?.jsonPrimitive?.contentOrNull) {
            "open" -> SenseDpiScope.OPEN
            "sni" -> SenseDpiScope.SNI_FILTERED
            "ip" -> SenseDpiScope.IP_FILTERED
            else -> SenseDpiScope.UNKNOWN
        }
        val uploadVolume = when (obj["upload_volume"]?.jsonPrimitive?.contentOrNull) {
            "ok" -> SenseUploadVolume.OK
            "cut" -> SenseUploadVolume.CUT
            "unknown" -> SenseUploadVolume.UNKNOWN
            else -> SenseUploadVolume.SKIPPED
        }

        val stratRaw = obj["recommended_strategy"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val strategy = when (stratRaw) {
            "MASQUE_H3" -> RecommendedStrategy.MASQUE_H3
            "MASQUE_H2_FRAGMENT" -> RecommendedStrategy.MASQUE_H2_FRAGMENT
            "WIREGUARD_NOIZE" -> RecommendedStrategy.WIREGUARD_NOIZE
            "GOOL_TWO_HOP" -> RecommendedStrategy.GOOL_TWO_HOP
            "EMERGENCY_OVERLAY" -> RecommendedStrategy.EMERGENCY_OVERLAY
            else -> if (udpOk) RecommendedStrategy.MASQUE_H3 else RecommendedStrategy.MASQUE_H2_FRAGMENT
        }

        return NetworkDiagnosisResult(
            udpQuicReachable = udpOk,
            udpRttMs = udpRtt,
            bestUdpPeer = udpPeer,
            tcpTlsFragmentReachable = tcpOk,
            tcpRttMs = tcpRtt,
            bestTcpPeer = tcpPeer,
            cloudflareEdgeReachable = cfOk,
            dnsPoisoned = dnsPoisoned,
            recommendedStrategy = strategy,
            elapsedMs = elapsed,
            diagnosedAtEpochMs = nowMs,
            dpiScope = dpiScope,
            uploadVolume = uploadVolume
        )
    }

    fun formatDiagnosisSummary(diag: NetworkDiagnosisResult, lang: AppLanguage): String {
        val isFa = lang == AppLanguage.PERSIAN
        val udpPart = if (diag.udpQuicReachable) {
            if (isFa) "UDP: باز (${diag.udpRttMs}ms)" else "UDP: Open (${diag.udpRttMs}ms)"
        } else {
            if (isFa) "UDP: مسدود" else "UDP: Blocked"
        }
        val tcpPart = if (diag.tcpTlsFragmentReachable) {
            if (isFa) "TCP/TLS: باز (${diag.tcpRttMs}ms)" else "TCP/TLS: Open (${diag.tcpRttMs}ms)"
        } else {
            if (isFa) "TCP/TLS: مسدود" else "TCP/TLS: Blocked"
        }
        val dnsPart = if (diag.dnsPoisoned) {
            if (isFa) " • DNS مسموم" else " • DNS Hijacked"
        } else ""

        val recPart = when (diag.recommendedStrategy) {
            RecommendedStrategy.MASQUE_H3 ->
                "MASQUE H3"
            RecommendedStrategy.MASQUE_H2_FRAGMENT ->
                "HTTP/2 + Fragment"
            RecommendedStrategy.WIREGUARD_NOIZE ->
                "WireGuard + Noize"
            RecommendedStrategy.GOOL_TWO_HOP ->
                if (isFa) "Gool دوهاپ" else "Gool 2-Hop"
            RecommendedStrategy.EMERGENCY_OVERLAY ->
                if (isFa) "زنجیره اضطراری Psiphon/Tor" else "Emergency Psiphon/Tor"
        }
        val scopePart = when (diag.dpiScope) {
            SenseDpiScope.OPEN -> ""
            SenseDpiScope.SNI_FILTERED ->
                if (isFa) " • فیلتر نام (SNI)" else " • SNI filtering"
            SenseDpiScope.IP_FILTERED ->
                if (isFa) " • فیلتر آدرس (IP)" else " • IP filtering"
            SenseDpiScope.UNKNOWN -> ""
        }
        val volumePart = when (diag.uploadVolume) {
            SenseUploadVolume.CUT ->
                if (isFa) " • آپلود بعد از ~۶۴KB قطع می‌شود" else " • upload cut after ~64KB"
            else -> ""
        }
        return "$udpPart • $tcpPart$dnsPart$scopePart$volumePart → $recPart"
    }

    /**
     * Builds the ordered execution cascade for ArenaVpnService.
     *
     * Preserves user-specific routing, domestic .ir bypass, ad-blocking, custom bridges,
     * Psiphon region, and Zero Trust enrollment from [baseProfile] while adapting transport,
     * fragmentation, Noize, and per-ISP cached endpoints.
     */
    fun buildCascadeSteps(
        baseProfile: ArenaProfile,
        settings: GlobalSettings,
        diagnosis: NetworkDiagnosisResult?,
        cachedSlot: CachedNetworkSlot?,
        avoidEndpoints: Set<String> = emptySet(),
        wifiModemGuard: Boolean = false,
        preferTcpCarriers: Boolean = false,
        nowMs: Long = System.currentTimeMillis()
    ): List<CascadeStep> {
        // Fix-27 (Log-13): the Aether carrier must honour the same IPv4-trap learning
        // that Fix-13 gave the VLESS dial path.
        //
        // `NetworkCacheStore` records, per network, that IPv4 completes a TLS handshake
        // and then carries no body (three times), and holds that for three hours.
        // `NetworkCacheStore.isTcpPreferredForSlot` is already consulted a few lines
        // into buildCascadeStepsInternal for the exactly analogous UDP-degradation
        // memory -- but the family memory had no consumer here at all, so an
        // `IpStackMode.DUAL` profile kept dialling the trap first on the carrier leg
        // even after real traffic had proved IPv4 dead on that network.
        //
        // A profile the user pinned by hand is left alone: `IPV4_STRICT` and
        // `IPV6_PREFER` are explicit intent, and silently overriding them is the
        // "automatic did something I did not ask for" complaint this whole line of
        // fixes is trying to end. Only an *automatic* choice (AUTO or DUAL) is moved.
        val learnedV6 = NetworkCacheStore.isV4TrapForSlot(cachedSlot, nowMs)
        val effectiveBase = if (learnedV6 &&
            (baseProfile.ipStack == IpStackMode.AUTO || baseProfile.ipStack == IpStackMode.DUAL)
        ) {
            LogBuffer.append(
                "INFO",
                "[AutoPilot] IPv4 trap is armed on this network — carrier leg pinned to IPv6 for this cascade"
            )
            baseProfile.copy(ipStack = IpStackMode.IPV6)
        } else {
            baseProfile
        }
        val rawSteps = buildCascadeStepsInternal(
            baseProfile = effectiveBase,
            settings = settings,
            diagnosis = diagnosis,
            cachedSlot = cachedSlot,
            avoidEndpoints = avoidEndpoints,
            preferTcpCarriers = preferTcpCarriers,
            nowMs = nowMs
        )
        return adaptStepsForWifiModemGuard(
            steps = orderStepsForDpiScope(rawSteps, diagnosis?.dpiScope),
            wifiModemGuard = wifiModemGuard,
            preserveExplicitUserNoize = !settings.autoPilotEnabled
        )
    }

    /**
     * Re-orders the cascade for what the diagnosis measured about *where* the filter acts.
     *
     * This never adds, removes or edits a step: it is a stable partition, so the planner's own
     * preference order survives inside each group and a cascade that was tuned for a carrier
     * keeps that tuning. It also returns the list unchanged — the same objects, in the same
     * order — unless the diagnosis actually placed the filter, which needs the four-probe
     * measurement in `run_censorship_diagnosis`; a diagnosis recorded before that existed reads
     * as `UNKNOWN` and takes this path untouched.
     *
     *  - `SNI_FILTERED`: the name is what gets dropped, so a profile that carries a real ECH
     *    config goes first — ECH is the only thing here that keeps the name out of the
     *    ClientHello. Fragmentation does not help against a name filter by itself.
     *  - `IP_FILTERED`: the address is what gets dropped, so a step that leaves this address
     *    altogether goes first: a standalone overlay (Tor / Psiphon / Geph) or a saved gateway
     *    the same profile has already dialled. Rewriting the TLS record changes nothing about
     *    a destination address.
     */
    fun orderStepsForDpiScope(
        steps: List<CascadeStep>,
        dpiScope: SenseDpiScope?
    ): List<CascadeStep> {
        if (dpiScope == null ||
            dpiScope == SenseDpiScope.OPEN ||
            dpiScope == SenseDpiScope.UNKNOWN
        ) {
            return steps
        }
        val (first, rest) = steps.partition { step ->
            if (dpiScope == SenseDpiScope.SNI_FILTERED) {
                val cand = step.candidateProfile
                cand.echMode != EchMode.OFF ||
                    cand.echCustomBase64.isNotBlank() ||
                    cand.echDomain.isNotBlank()
            } else {
                val cand = step.candidateProfile
                cand.protocol.usesStandaloneOverlay ||
                    cand.hasAnySavedGateway() ||
                    cand.torChainMode != TorChainMode.OFF ||
                    cand.psiphonChainMode != PsiphonChainMode.OFF ||
                    cand.gephChainMode != GephChainMode.OFF
            }
        }
        if (first.isEmpty()) return steps
        return first + rest
    }

    /**
     * Router-safe step pacing for physical Home Wi-Fi (`TRANSPORT_WIFI` + `settings.wifiModemGuard`):
     * - Preserves 100% post-connect socket buffers, H2 stream windows, and line-rate throughput (`Tier::High`).
     * - Returns [steps] completely untouched when [wifiModemGuard] is false (e.g. 4G/5G cellular).
     * - On Wi-Fi fresh scans, remaps `BALANCED` / `THOROUGH` (`quiet_after_first = 12..30s`, `120..256` probes)
     *   to `TURBO` (`early_exit_first = true`, `quiet_after_first = 0s`) so scanning halts the instant the first
     *   clean gateway responds and softens UDP `Noize` decoy bursts (`4..6` junk packets -> `1` light decoy) to
     *   protect small `2048..4096`-slot home CPE `nf_conntrack` tables. Fresh Turbo steps retain enough time
     *   for Rust's 45s scan deadline plus connection promotion; live candidates can still extend by `+26s`.
     */
    fun adaptStepsForWifiModemGuard(
        steps: List<CascadeStep>,
        wifiModemGuard: Boolean,
        preserveExplicitUserNoize: Boolean = false
    ): List<CascadeStep> {
        if (!wifiModemGuard) return steps
        return steps.map { step ->
            adaptStepForWifiModemGuard(
                step = step,
                wifiModemGuard = true,
                preserveExplicitUserNoize = preserveExplicitUserNoize
            )
        }
    }

    fun adaptStepForWifiModemGuard(
        step: CascadeStep,
        wifiModemGuard: Boolean,
        preserveExplicitUserNoize: Boolean = false
    ): CascadeStep {
        if (!wifiModemGuard) return step
        val cand = step.candidateProfile
        if (cand.protocol.usesStandaloneOverlay ||
            cand.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL ||
            cand.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL) return step
        val lockedSinglePeer = cand.hasAnySavedGateway() && cand.lockPeerNoRescan
        // CPE modem fix: BALANCED→TURBO hammered CPE NAT (2079 candidates). Keep BALANCED on wifi to limit scan fan-out.
        // Only THOROUGH/IRONCLAD→BALANCED gentle downgrade, never upscale to TURBO on CPE.
        val adaptedScanMode = if (!lockedSinglePeer) {
            when (cand.scanMode) {
                ScanMode.THOROUGH, ScanMode.IRONCLAD -> ScanMode.BALANCED
                ScanMode.TURBO -> ScanMode.BALANCED
                else -> cand.scanMode
            }
        } else {
            cand.scanMode
        }
        val adaptedNoize = when {
            cand.noizeProfile == NoizeProfile.OFF || cand.noizeProfile == NoizeProfile.LIGHT -> cand.noizeProfile
            preserveExplicitUserNoize && cand.noizeProfile == NoizeProfile.AGGRESSIVE -> cand.noizeProfile
            else -> NoizeProfile.LIGHT
        }
        // Do not shorten a step that also needs an overlay bootstrap.
        val hasOverlay = cand.torChainMode != TorChainMode.OFF ||
            cand.psiphonChainMode != PsiphonChainMode.OFF || cand.gephChainMode != GephChainMode.OFF
        val adaptedBudgetMs = if (!hasOverlay && !cand.hasAnySavedGateway() && step.connectBudgetMs > 18_000L) {
            if (adaptedScanMode == ScanMode.TURBO) {
                // Rust's Turbo prober has a 45s deadline. The old 25.9/32s Wi-Fi budgets
                // killed the native scan before it could finish and triggered needless retries.
                maxOf(TURBO_STEP_BUDGET_MS, step.connectBudgetMs.coerceAtMost(75_000L))
            } else {
                // Never cap a non-Turbo mode below its own native scan budget (e.g. Ironclad=180s).
                step.connectBudgetMs
            }
        } else {
            step.connectBudgetMs
        }
        return step.copy(
            candidateProfile = cand.copy(
                scanMode = adaptedScanMode,
                noizeProfile = adaptedNoize
            ),
            connectBudgetMs = adaptedBudgetMs
        )
    }

    private fun buildCascadeStepsInternal(
        baseProfile: ArenaProfile,
        settings: GlobalSettings,
        diagnosis: NetworkDiagnosisResult?,
        cachedSlot: CachedNetworkSlot?,
        avoidEndpoints: Set<String> = emptySet(),
        preferTcpCarriers: Boolean = false,
        nowMs: Long = System.currentTimeMillis()
    ): List<CascadeStep> {
        val udpAllowed = diagnosis?.udpQuicReachable ?: true
        val tcpReachable = diagnosis?.tcpTlsFragmentReachable ?: true
        val cfBlocked = diagnosis != null && !diagnosis.cloudflareEdgeReachable
        val preferTcpWindow = preferTcpCarriers || NetworkCacheStore.isTcpPreferredForSlot(cachedSlot, nowMs)
        val forceGephTcp = !udpAllowed || preferTcpWindow

        // Manual mode (Auto-Pilot disabled): optionally try matching Per-ISP cached peer first, then exact profile
        if (!settings.autoPilotEnabled) {
            val steps = mutableListOf<CascadeStep>()
            if (settings.perIspCacheEnabled &&
                !baseProfile.hasAnySavedGateway() &&
                !baseProfile.protocol.isTwoHopProtocol &&
                !baseProfile.protocol.usesStandaloneOverlay
            ) {
                val cached = NetworkCacheStore.selectBestCachedEndpoint(
                    slot = cachedSlot,
                    udpAllowed = udpAllowed,
                    avoidEndpoints = avoidEndpoints,
                    nowMs = nowMs
                )?.takeIf { it.protocol == baseProfile.protocol }

                if (cached != null) {
                    steps.add(
                        0, // FIX: Speed — cached IP must be FIRST (was appended last, so 60s wasted on dead protocols first)
                        CascadeStep(
                            id = "manual_isp_cache",
                            titleFa = "اتصال سریع با IP ذخیره‌شده این شبکه (${cached.endpoint})",
                            titleEn = "Fast ISP Cache (${cached.endpoint})",
                            candidateProfile = applyFastCachedPeer(baseProfile, cached.endpoint, cached.protocol),
                            connectBudgetMs = 8_000L,
                            cachedEndpointUsed = cached.endpoint
                        )
                    )
                }
            }

            if (baseProfile.protocol.isTwoHopProtocol && baseProfile.hasAnySavedGateway()) {
                val outer = baseProfile.resolvedOuterHop()
                val inner = baseProfile.resolvedInnerHop()
                val hopAvoided = (outer.isNotEmpty() && outer in avoidEndpoints) ||
                    (inner.isNotEmpty() && inner in avoidEndpoints)

                if (!hopAvoided || baseProfile.lockPeerNoRescan) {
                    val gwDisp = baseProfile.effectiveGatewayDisplay()
                    steps.add(
                        CascadeStep(
                            id = "manual_two_hop_saved",
                            titleFa = "${baseProfile.name} ($gwDisp)",
                            titleEn = "${baseProfile.name} ($gwDisp)",
                            candidateProfile = baseProfile,
                            connectBudgetMs = if (baseProfile.lockPeerNoRescan) 22_000L else 18_000L,
                            cachedEndpointUsed = outer
                        )
                    )
                }
                if (!baseProfile.lockPeerNoRescan) {
                    val rescanProto = if (baseProfile.usesWiwClassicEngine()) {
                        AetherProtocol.GOOL_CLASSIC
                    } else {
                        baseProfile.protocol
                    }
                    val freshRescan = baseProfile.clearSavedGateways().copy(protocol = rescanProto)
                    steps.add(
                        CascadeStep(
                            id = "manual_two_hop_rescan",
                            titleFa = "${baseProfile.name} (اسکن مجدد هاپ‌های تازه)",
                            titleEn = "${baseProfile.name} (Fresh Two-Hop Rescan)",
                            candidateProfile = freshRescan,
                            connectBudgetMs = scanBudgetMsFor(freshRescan)
                        )
                    )
                }
                return steps
            }

            val manualCandidate = baseProfile.copy(
                customPeer = if (baseProfile.customPeer in avoidEndpoints && !baseProfile.lockPeerNoRescan) {
                    ""
                } else {
                    baseProfile.customPeer
                },
                h2Peer = if (baseProfile.protocol == AetherProtocol.MASQUE_H2 &&
                    baseProfile.h2Peer in avoidEndpoints && !baseProfile.lockPeerNoRescan) {
                    ""
                } else {
                    baseProfile.h2Peer
                }
            )
            steps.add(
                CascadeStep(
                    id = "manual_selected_profile",
                    titleFa = baseProfile.name,
                    titleEn = baseProfile.name,
                    candidateProfile = manualCandidate,
                    connectBudgetMs = scanBudgetMsFor(manualCandidate)
                )
            )
            return steps
        }

        // Smart Auto-Pilot Mode Enabled:
        val steps = mutableListOf<CascadeStep>()
        val isZeroTrust = baseProfile.ztEnabled && baseProfile.ztTeamName.isNotBlank()
        val savedProfileGw = baseProfile.effectiveGateway()
        val hasOverlayChain = baseProfile.torChainMode != TorChainMode.OFF ||
            baseProfile.psiphonChainMode != PsiphonChainMode.OFF ||
            baseProfile.gephChainMode != GephChainMode.OFF

        // If Cloudflare edges appear completely unreachable on both UDP & TCP (severe blackout / whitelist),
        // still honor any proven Per-ISP cached TCP peer or explicitly chosen user Aether profile first,
        // then prioritize non-Cloudflare emergency overlays (unless Zero Trust requires Cloudflare).
        if (cfBlocked && !isZeroTrust) {
            if (settings.perIspCacheEnabled && !baseProfile.protocol.usesStandaloneOverlay && !hasOverlayChain) {
                val cached = NetworkCacheStore.selectBestCachedEndpoint(
                    slot = cachedSlot,
                    udpAllowed = false,
                    avoidEndpoints = avoidEndpoints,
                    stickyActiveEndpoint = savedProfileGw,
                    nowMs = nowMs
                )
                if (cached != null && !cached.protocol.usesStandaloneOverlay) {
                    steps.add(
                        CascadeStep(
                            id = "step0_isp_cache",
                            titleFa = "حافظه هوشمند شبکه (${cached.protocol.badge} • ${cached.endpoint})",
                            titleEn = "ISP Clean Cache (${cached.protocol.badge} • ${cached.endpoint})",
                            candidateProfile = applyFastCachedPeer(baseProfile, cached.endpoint, cached.protocol),
                            connectBudgetMs = 10_000L,
                            cachedEndpointUsed = cached.endpoint
                        )
                    )
                }
            }

            var addedMasqueH2 = false
            val reverseCarrierSelected = baseProfile.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL ||
                baseProfile.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL
            if (reverseCarrierSelected) {
                steps.add(CascadeStep(
                    id = "step0_selected_profile",
                    titleFa = baseProfile.name,
                    titleEn = baseProfile.name,
                    candidateProfile = baseProfile,
                    connectBudgetMs = scanBudgetMsFor(baseProfile)
                ))
            }
            val userChoseExplicitCfProfile = !reverseCarrierSelected &&
                ((baseProfile.protocol != AetherProtocol.MASQUE_H3 && !baseProfile.protocol.usesStandaloneOverlay) ||
                    savedProfileGw.isNotBlank())
            if (userChoseExplicitCfProfile) {
                when (baseProfile.protocol) {
                    AetherProtocol.MASQUE_H2 -> {
                        steps.add(buildMasqueH2FragmentStep(baseProfile, avoidEndpoints).copy(connectBudgetMs = 16_000L))
                        addedMasqueH2 = true
                    }
                    AetherProtocol.GOOL, AetherProtocol.GOOL_CLASSIC -> {
                        steps.add(
                            CascadeStep(
                                id = "step0_selected_gool_tcp",
                                titleFa = "${baseProfile.name} (TCP + Fragment)",
                                titleEn = "${baseProfile.name} (TCP + Fragment)",
                                candidateProfile = baseProfile.copy(
                                    protocol = AetherProtocol.GOOL,
                                    masqueUseH2ForMultiHop = true,
                                    fragmentEnabled = true,
                                    fragmentSize = baseProfile.fragmentSize.ifBlank { "14-28" },
                                    fragmentDelay = baseProfile.fragmentDelay.ifBlank { "1-4" },
                                    scanMode = ScanMode.TURBO,
                                    startupSecs = 16,
                                    validateSecs = 7
                                ),
                                connectBudgetMs = 18_000L
                            )
                        )
                    }
                    AetherProtocol.MASQUE_IN_MASQUE -> {
                        steps.add(
                            CascadeStep(
                                id = "step0_selected_mim_tcp",
                                titleFa = "${baseProfile.name} (TCP + Fragment)",
                                titleEn = "${baseProfile.name} (TCP + Fragment)",
                                candidateProfile = baseProfile.copy(
                                    masqueUseH2ForMultiHop = true,
                                    fragmentEnabled = true,
                                    fragmentSize = baseProfile.fragmentSize.ifBlank { "14-28" },
                                    fragmentDelay = baseProfile.fragmentDelay.ifBlank { "1-4" },
                                    scanMode = ScanMode.TURBO,
                                    startupSecs = 16,
                                    validateSecs = 7
                                ),
                                connectBudgetMs = 18_000L
                            )
                        )
                    }
                    else -> {
                        if (savedProfileGw.isNotBlank() && savedProfileGw !in avoidEndpoints &&
                            (baseProfile.protocol != AetherProtocol.MASQUE_H3 || udpAllowed || baseProfile.lockPeerNoRescan)) {
                            steps.add(
                                CascadeStep(
                                    id = "step0_selected_saved_peer",
                                    titleFa = "${baseProfile.name} ($savedProfileGw)",
                                    titleEn = "${baseProfile.name} ($savedProfileGw)",
                                    candidateProfile = baseProfile.copy(startupSecs = 12, validateSecs = 6),
                                    connectBudgetMs = 13_000L,
                                    cachedEndpointUsed = savedProfileGw
                                )
                            )
                        } else {
                            steps.add(buildMasqueH2FragmentStep(baseProfile, avoidEndpoints).copy(connectBudgetMs = 16_000L))
                            addedMasqueH2 = true
                        }
                    }
                }
            }

            when (baseProfile.protocol) {
                AetherProtocol.GEPH_ONLY -> {
                    steps.add(buildGephLifelineEmergencyStep(baseProfile, forceGephTcp))
                    steps.add(buildPsiphonEmergencyStep(baseProfile))
                    steps.add(buildTorEmergencyStep(baseProfile))
                }
                AetherProtocol.TOR_ONLY -> {
                    steps.add(buildTorEmergencyStep(baseProfile))
                    steps.add(buildPsiphonEmergencyStep(baseProfile))
                    steps.add(buildGephLifelineEmergencyStep(baseProfile, forceGephTcp))
                }
                AetherProtocol.PSIPHON_ONLY -> {
                    steps.add(buildPsiphonEmergencyStep(baseProfile))
                    steps.add(buildGephLifelineEmergencyStep(baseProfile, forceGephTcp))
                    steps.add(buildTorEmergencyStep(baseProfile))
                }
                else -> {
                    steps.add(buildPsiphonEmergencyStep(baseProfile))
                    steps.add(buildTorEmergencyStep(baseProfile))
                    steps.add(buildGephLifelineEmergencyStep(baseProfile, forceGephTcp))
                    if (!addedMasqueH2) {
                        steps.add(buildMasqueH2FragmentStep(baseProfile, avoidEndpoints))
                    }
                }
            }
            return steps
        }

        // Honor any explicitly chosen non-default protocol (WireGuard, Gool, WiW, MiM, H2, Tor, Psiphon),
        // any profile with an active overlay chain (Tor/Psiphon/Geph5), OR any profile with a saved gateway FIRST!
        val explicitProtocolChosen = baseProfile.protocol != AetherProtocol.MASQUE_H3 || hasOverlayChain
        if (explicitProtocolChosen || (savedProfileGw.isNotBlank() && udpAllowed)) {
            if (baseProfile.protocol.isTwoHopProtocol && baseProfile.hasAnySavedGateway()) {
                val outer = baseProfile.resolvedOuterHop()
                val inner = baseProfile.resolvedInnerHop()
                val hopAvoided = (outer.isNotEmpty() && outer in avoidEndpoints) ||
                    (inner.isNotEmpty() && inner in avoidEndpoints)

                if ((!hopAvoided && (udpAllowed || baseProfile.masqueUseH2ForMultiHop || baseProfile.usesWiwClassicEngine())) ||
                    baseProfile.lockPeerNoRescan
                ) {
                    val gwDisp = baseProfile.effectiveGatewayDisplay()
                    steps.add(
                        CascadeStep(
                            id = "step0_selected_two_hop_saved",
                            titleFa = "${baseProfile.name} ($gwDisp)",
                            titleEn = "${baseProfile.name} ($gwDisp)",
                            candidateProfile = baseProfile,
                            connectBudgetMs = 20_000L,
                            cachedEndpointUsed = outer
                        )
                    )
                }
                if (!baseProfile.lockPeerNoRescan) {
                    val rescanProto = if (baseProfile.usesWiwClassicEngine()) {
                        AetherProtocol.GOOL_CLASSIC
                    } else {
                        baseProfile.protocol
                    }
                    val rescanMode = if (baseProfile.scanMode == ScanMode.BALANCED) {
                        ScanMode.TURBO
                    } else {
                        baseProfile.scanMode
                    }
                    if (udpAllowed || baseProfile.masqueUseH2ForMultiHop || baseProfile.usesWiwClassicEngine()) {
                        val freshRescan = baseProfile.clearSavedGateways().copy(
                            protocol = rescanProto,
                            scanMode = rescanMode
                        )
                        steps.add(
                            CascadeStep(
                                id = "step0_selected_two_hop_rescan",
                                titleFa = "${baseProfile.name} (اسکن مجدد دو هاپ تازه)",
                                titleEn = "${baseProfile.name} (Fresh Two-Hop Rescan)",
                                candidateProfile = freshRescan,
                                connectBudgetMs = scanBudgetMsFor(freshRescan)
                            )
                        )
                    }
                    // On UDP-throttled mobile carriers (e.g. MCI), automatically try TCP HTTP/2 + Fragment
                    // for Gool / MASQUE-in-MASQUE so 2-hop chaining succeeds even when QUIC :443 is dropped!
                    if (!baseProfile.usesWiwClassicEngine() &&
                        !baseProfile.masqueUseH2ForMultiHop &&
                        rescanProto in setOf(AetherProtocol.GOOL, AetherProtocol.MASQUE_IN_MASQUE)
                    ) {
                        val h2TwoHop = baseProfile.clearSavedGateways().copy(
                            protocol = rescanProto,
                            masqueUseH2ForMultiHop = true,
                            fragmentEnabled = true,
                            fragmentSize = baseProfile.fragmentSize.ifBlank { "14-28" },
                            fragmentDelay = baseProfile.fragmentDelay.ifBlank { "1-4" },
                            scanMode = ScanMode.TURBO
                        )
                        steps.add(
                            CascadeStep(
                                id = "step0_two_hop_h2_frag",
                                titleFa = "${baseProfile.name} (دو هاپ روی TCP H2 + فرگمنت)",
                                titleEn = "${baseProfile.name} (Two-Hop over TCP H2 + Fragment)",
                                candidateProfile = h2TwoHop,
                                connectBudgetMs = 28_000L
                            )
                        )
                    }
                }
            } else {
                val usableGw = if (savedProfileGw in avoidEndpoints && !baseProfile.lockPeerNoRescan) "" else savedProfileGw
                val step0ScanMode = if (usableGw.isBlank() && baseProfile.scanMode == ScanMode.BALANCED) {
                    // In Auto-Pilot cascade, use early-exit TURBO so the first clean IP connects in 2-5s
                    // instead of waiting 80-120s for 6 candidates!
                    ScanMode.TURBO
                } else {
                    baseProfile.scanMode
                }
                val isUdpOuterWithChain = hasOverlayChain &&
                    baseProfile.protocol in setOf(AetherProtocol.MASQUE_H3, AetherProtocol.WIREGUARD)

                val selectedH3KnownBlocked = baseProfile.protocol == AetherProtocol.MASQUE_H3 &&
                    diagnosis?.udpQuicReachable == false && !baseProfile.lockPeerNoRescan
                if ((!isUdpOuterWithChain || udpAllowed || baseProfile.lockPeerNoRescan) && !selectedH3KnownBlocked) {
                    val minStartupSecs = when {
                        baseProfile.protocol == AetherProtocol.TOR_ONLY -> maxOf(baseProfile.startupSecs, 55)
                        baseProfile.protocol == AetherProtocol.PSIPHON_ONLY || hasOverlayChain ->
                            maxOf(baseProfile.startupSecs, 42)
                        else -> baseProfile.startupSecs
                    }
                    val step0Candidate = baseProfile.copy(
                        customPeer = usableGw,
                        h2Peer = if (baseProfile.h2Peer in avoidEndpoints && !baseProfile.lockPeerNoRescan) "" else baseProfile.h2Peer,
                        scanMode = step0ScanMode,
                        startupSecs = minStartupSecs
                    )
                    steps.add(
                        CascadeStep(
                            id = "step0_selected_profile",
                            titleFa = if (usableGw.isNotBlank()) {
                                "${baseProfile.name} (${usableGw})"
                            } else {
                                baseProfile.name
                            },
                            titleEn = if (usableGw.isNotBlank()) {
                                "${baseProfile.name} ($usableGw)"
                            } else {
                                baseProfile.name
                            },
                            candidateProfile = step0Candidate,
                            connectBudgetMs = scanBudgetMsFor(step0Candidate)
                        )
                    )
                }

                // If Psiphon came up but WARP cannot register or connect through it, retain a
                // usable standalone Psiphon fallback before switching to other protocols.
                if (baseProfile.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL &&
                    !isZeroTrust && steps.isNotEmpty()) {
                    steps.add(buildPsiphonEmergencyStep(baseProfile))
                }

                // Preserve user's Tor/Psiphon/Geph5 chain over TCP MASQUE H2 + Fragment when UDP fails on mobile carriers!
                if (isUdpOuterWithChain && !baseProfile.lockPeerNoRescan) {
                    val chainedH2 = baseProfile.copy(
                        protocol = AetherProtocol.MASQUE_H2,
                        fragmentEnabled = true,
                        fragmentSize = baseProfile.fragmentSize.ifBlank { "14-28" },
                        fragmentDelay = baseProfile.fragmentDelay.ifBlank { "1-4" },
                        scanMode = ScanMode.TURBO,
                        customPeer = "",
                        h2Peer = "",
                        startupSecs = maxOf(baseProfile.startupSecs, 42),
                        validateSecs = 9
                    )
                    steps.add(
                        CascadeStep(
                            id = "step0_chain_h2_frag",
                            titleFa = "${baseProfile.name} (زنجیره روی MASQUE H2 + فرگمنت)",
                            titleEn = "${baseProfile.name} (Chain over MASQUE H2 + Fragment)",
                            candidateProfile = chainedH2,
                            connectBudgetMs = maxOf(52_000L, scanBudgetMsFor(chainedH2))
                        )
                    )
                }

                // Fresh two-hop Gool / MiM without saved gateways: also add TCP H2 + Fragment fallback!
                if (!baseProfile.lockPeerNoRescan &&
                    !baseProfile.usesWiwClassicEngine() &&
                    !baseProfile.masqueUseH2ForMultiHop &&
                    baseProfile.protocol in setOf(AetherProtocol.GOOL, AetherProtocol.MASQUE_IN_MASQUE)
                ) {
                    val h2TwoHop = baseProfile.clearSavedGateways().copy(
                        masqueUseH2ForMultiHop = true,
                        fragmentEnabled = true,
                        fragmentSize = baseProfile.fragmentSize.ifBlank { "14-28" },
                        fragmentDelay = baseProfile.fragmentDelay.ifBlank { "1-4" },
                        scanMode = ScanMode.TURBO
                    )
                    steps.add(
                        CascadeStep(
                            id = "step0_two_hop_h2_frag",
                            titleFa = "${baseProfile.name} (دو هاپ روی TCP H2 + فرگمنت)",
                            titleEn = "${baseProfile.name} (Two-Hop over TCP H2 + Fragment)",
                            candidateProfile = h2TwoHop,
                            connectBudgetMs = 28_000L
                        )
                    )
                }
            }
        }

        // If the user explicitly selected standalone Tor (`TOR_ONLY`), NEVER silently downgrade
        // their onion-routing session into unbridged single-hop Cloudflare WARP (`loc=IR`)!
        // Instead, fall back only across automatic obfs4/Snowflake bridges and standalone anti-censorship overlays.
        if (baseProfile.protocol == AetherProtocol.TOR_ONLY) {
            if (baseProfile.torBridgeMode != TorBridgeMode.FORCED_BRIDGES || baseProfile.torManualBridges.isNotBlank()) {
                steps.add(
                    buildTorEmergencyStep(
                        baseProfile.copy(
                            torManualBridges = "",
                            torBridgeMode = TorBridgeMode.FORCED_BRIDGES,
                            startupSecs = maxOf(baseProfile.startupSecs, 55)
                        )
                    )
                )
            }
            if (!isZeroTrust) {
                steps.add(buildGephLifelineEmergencyStep(baseProfile, forceGephTcp))
                steps.add(buildPsiphonEmergencyStep(baseProfile))
            }
            return steps
        }

        // An explicitly selected standalone overlay must not fall through to unbridged
        // single-hop WARP when its own path fails. Other standalone overlays remain fallbacks.
        if (baseProfile.protocol == AetherProtocol.PSIPHON_ONLY && !hasOverlayChain) {
            if (!isZeroTrust) {
                steps.add(buildGephLifelineEmergencyStep(baseProfile, forceGephTcp))
                steps.add(buildTorEmergencyStep(baseProfile))
            }
            return steps
        }
        if (baseProfile.protocol == AetherProtocol.GEPH_ONLY && !hasOverlayChain) {
            if (!isZeroTrust) {
                steps.add(buildPsiphonEmergencyStep(baseProfile))
                steps.add(buildTorEmergencyStep(baseProfile))
            }
            return steps
        }

        // Instant Per-ISP Verified Endpoint Cache (sub-second reconnect)
        // Skip for standalone overlays or overlay chains (`psiphonChainMode`/`torChainMode`/`gephChainMode`),
        // because an 11s single-peer cache step either starves Psiphon/Tor CDN bootstrap or poisons clean cache peers!
        if (settings.perIspCacheEnabled && !cfBlocked && !baseProfile.protocol.usesStandaloneOverlay && !hasOverlayChain) {
            val cached = NetworkCacheStore.selectBestCachedEndpoint(
                slot = cachedSlot,
                udpAllowed = udpAllowed,
                avoidEndpoints = avoidEndpoints,
                stickyActiveEndpoint = savedProfileGw,
                nowMs = nowMs
            )
            if (cached != null &&
                cached.endpoint != savedProfileGw &&
                (!isZeroTrust || !cached.protocol.usesStandaloneOverlay)
            ) {
                steps.add(
                    CascadeStep(
                        id = "step0_isp_cache",
                        titleFa = "حافظه هوشمند شبکه (${cached.protocol.badge} • ${cached.endpoint})",
                        titleEn = "ISP Clean Cache (${cached.protocol.badge} • ${cached.endpoint})",
                        candidateProfile = applyFastCachedPeer(baseProfile, cached.endpoint, cached.protocol),
                        connectBudgetMs = 11_000L,
                        cachedEndpointUsed = cached.endpoint
                    )
                )
            }
        }

        val singleHopExitLoc = if (baseProfile.protocol.isTwoHopProtocol) "" else baseProfile.exitLocSpec

        // LN-14: During a post-outage heavy-UDP-loss window, promote lossless TCP/TLS (MASQUE H2) ahead of UDP!
        val h2PromotedFirst = preferTcpWindow && tcpReachable
        if (h2PromotedFirst) {
            steps.add(buildMasqueH2FragmentStep(baseProfile, avoidEndpoints))
        }

        // Step 1: MASQUE HTTP/3 + QUIC v2 + Firewall Noize (only when UDP is not confirmed dead)
        if (udpAllowed) {
            steps.add(
                CascadeStep(
                    id = "step1_masque_h3",
                    titleFa = "MASQUE HTTP/3 + QUIC v2 (حداکثر سرعت)",
                    titleEn = "MASQUE HTTP/3 + QUIC v2 (High Speed)",
                    candidateProfile = baseProfile.copy(
                        protocol = AetherProtocol.MASQUE_H3,
                        quicV2Opener = true,
                        scanMode = ScanMode.TURBO,
                        noizeProfile = if (baseProfile.noizeProfile == NoizeProfile.OFF) {
                            NoizeProfile.FIREWALL
                        } else {
                            baseProfile.noizeProfile
                        },
                        customPeer = "",
                        h2Peer = "",
                        wgPeer = "",
                        torChainMode = TorChainMode.OFF,
                        psiphonChainMode = PsiphonChainMode.OFF,
                        gephChainMode = GephChainMode.OFF,
                        exitLocSpec = singleHopExitLoc,
                        startupSecs = 14,
                        validateSecs = 8
                    ),
                    // Zero-candidate probe ceiling: if even 1 QUIC gateway responds, `ArenaVpnService`
                    // automatically extends the step deadline by +26s; if 0 respond (e.g. MCI WARP UDP
                    // blackhole despite 1.1.1.1 answering), pivot rapidly to dual-stack MASQUE H2!
                    connectBudgetMs = 11_000L
                )
            )
        }

        // Step 2: MASQUE HTTP/2 over TCP + TLS ClientHello Fragmentation (bypasses 100% UDP blocks)
        if (!h2PromotedFirst && (tcpReachable || !udpAllowed)) {
            steps.add(buildMasqueH2FragmentStep(baseProfile, avoidEndpoints))
        }

        // Step 3: WireGuard + Aggressive Noize (when UDP works cleanly, e.g. TCP SNI throttled)
        if (udpAllowed && !isZeroTrust) {
            steps.add(
                CascadeStep(
                    id = "step3_wg_noize",
                    titleFa = "WireGuard + مبهم‌سازی تهاجمی Noize",
                    titleEn = "WireGuard + Aggressive Noize",
                    candidateProfile = baseProfile.copy(
                        protocol = AetherProtocol.WIREGUARD,
                        scanMode = ScanMode.TURBO,
                        noizeProfile = NoizeProfile.AGGRESSIVE,
                        customPeer = "",
                        wgPeer = "",
                        torChainMode = TorChainMode.OFF,
                        psiphonChainMode = PsiphonChainMode.OFF,
                        gephChainMode = GephChainMode.OFF,
                        exitLocSpec = singleHopExitLoc,
                        startupSecs = 14,
                        validateSecs = 8
                    ),
                    connectBudgetMs = 12_000L
                )
            )
        }

        // Step 4: Two-Hop Gool (WireGuard inside MASQUE — defeats single-hop WARP throttling)
        if (!isZeroTrust) {
            val useH2Outer = !udpAllowed || preferTcpWindow
            steps.add(
                CascadeStep(
                    id = "step4_gool_2hop",
                    titleFa = if (useH2Outer) "تونل دولایه Gool روی TCP + Fragment" else "تونل دولایه ضدتروتلینگ Gool",
                    titleEn = if (useH2Outer) "Two-Hop Gool over TCP + Fragment" else "Two-Hop Gool Anti-Throttle",
                    candidateProfile = baseProfile.copy(
                        protocol = AetherProtocol.GOOL,
                        masqueUseH2ForMultiHop = useH2Outer,
                        quicV2Opener = true,
                        fragmentEnabled = true,
                        fragmentSize = "14-28",
                        fragmentDelay = "1-4",
                        scanMode = ScanMode.TURBO,
                        noizeProfile = NoizeProfile.AGGRESSIVE,
                        customPeer = "",
                        torChainMode = TorChainMode.OFF,
                        psiphonChainMode = PsiphonChainMode.OFF,
                        gephChainMode = GephChainMode.OFF,
                        startupSecs = 22,
                        validateSecs = 9
                    ),
                    connectBudgetMs = 30_000L
                )
            )

            // Step 5..7: Emergency Blackout Fallbacks (Geph5 Lifeline, CDN-Fronted Psiphon, Pluggable-Transport Tor)
            if (baseProfile.torManualBridges.isNotBlank()) {
                steps.add(buildTorEmergencyStep(baseProfile))
                steps.add(buildGephLifelineEmergencyStep(baseProfile, forceGephTcp))
                steps.add(buildPsiphonEmergencyStep(baseProfile))
            } else {
                steps.add(buildGephLifelineEmergencyStep(baseProfile, forceGephTcp))
                steps.add(buildPsiphonEmergencyStep(baseProfile))
                steps.add(buildTorEmergencyStep(baseProfile))
            }
        }

        return steps
    }

    private fun applyFastCachedPeer(
        base: ArenaProfile,
        endpoint: String,
        protocol: AetherProtocol
    ): ArenaProfile {
        val strippedBase = base.copy(
            torChainMode = TorChainMode.OFF,
            psiphonChainMode = PsiphonChainMode.OFF,
            gephChainMode = GephChainMode.OFF,
            exitLocSpec = if (base.protocol.isTwoHopProtocol) "" else base.exitLocSpec
        )
        return when (protocol) {
            AetherProtocol.MASQUE_H2 -> strippedBase.copy(
                protocol = AetherProtocol.MASQUE_H2,
                customPeer = endpoint,
                lockPeerNoRescan = true,
                h2Peer = "",
                fragmentEnabled = true,
                fragmentSize = strippedBase.fragmentSize.ifBlank { "14-28" },
                fragmentDelay = strippedBase.fragmentDelay.ifBlank { "1-4" },
                scanMode = ScanMode.TURBO,
                startupSecs = 10,
                validateSecs = 6
            )
            AetherProtocol.WIREGUARD -> strippedBase.copy(
                protocol = AetherProtocol.WIREGUARD,
                customPeer = endpoint,
                lockPeerNoRescan = true,
                wgPeer = "",
                noizeProfile = if (strippedBase.noizeProfile == NoizeProfile.OFF) NoizeProfile.FIREWALL else strippedBase.noizeProfile,
                scanMode = ScanMode.TURBO,
                startupSecs = 10,
                validateSecs = 6
            )
            else -> strippedBase.copy(
                protocol = protocol,
                customPeer = endpoint,
                lockPeerNoRescan = true,
                quicV2Opener = true,
                scanMode = ScanMode.TURBO,
                startupSecs = 10,
                validateSecs = 6
            )
        }
    }

    /**
     * Aligns Kotlin's step timeout with Aether's native prober deadlines. Turbo is 45s in
     * `core/aether/src/prober.rs`; its step also needs time to establish and promote a found tunnel.
     */
    fun scanBudgetMsFor(profile: ArenaProfile): Long {
        if (profile.protocol == AetherProtocol.TOR_ONLY ||
            profile.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL) return 180_000L
        if (profile.protocol == AetherProtocol.PSIPHON_ONLY ||
            profile.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL) return 180_000L
        if (profile.protocol.usesStandaloneOverlay) return 45_000L
        val hasOverlay = profile.torChainMode != TorChainMode.OFF ||
            profile.psiphonChainMode != PsiphonChainMode.OFF ||
            profile.gephChainMode != GephChainMode.OFF
        if (profile.hasAnySavedGateway() &&
            !hasOverlay &&
            (profile.lockPeerNoRescan || profile.protocol.isTwoHopProtocol)
        ) {
            return 20_000L
        }
        val multiHopBonus = when {
            hasOverlay -> 24_000L
            profile.protocol in setOf(
                AetherProtocol.GOOL,
                AetherProtocol.GOOL_CLASSIC,
                AetherProtocol.MASQUE_IN_MASQUE
            ) -> 14_000L
            else -> 0L
        }

        val base = when (profile.scanMode) {
            ScanMode.TURBO -> TURBO_STEP_BUDGET_MS
            ScanMode.VERIFIED -> 72_000L
            ScanMode.BALANCED -> 96_000L
            ScanMode.IRONCLAD -> 195_000L
            ScanMode.THOROUGH -> 310_000L
        }
        val budget = base + multiHopBonus
        // The outer tunnel scan and Tor bootstrap share this step's deadline.
        return if (profile.torChainMode == TorChainMode.CHAIN_INSIDE_TUNNEL ||
            profile.psiphonChainMode == PsiphonChainMode.CHAIN_INSIDE_TUNNEL) {
            maxOf(budget, 180_000L)
        } else budget
    }

    private fun buildMasqueH2FragmentStep(base: ArenaProfile, avoidEndpoints: Set<String>): CascadeStep {
        val singleHopExitLoc = if (base.protocol.isTwoHopProtocol) "" else base.exitLocSpec
        return CascadeStep(
            id = "step2_masque_h2_frag",
            titleFa = "MASQUE HTTP/2 + فرگمنت TLS (عبور از مسدودی UDP)",
            titleEn = "MASQUE HTTP/2 + TLS Fragment (Anti-UDP Block)",
            candidateProfile = base.copy(
                protocol = AetherProtocol.MASQUE_H2,
                fragmentEnabled = true,
                fragmentSize = if (base.protocol == AetherProtocol.MASQUE_H2) base.fragmentSize.ifBlank { "14-28" } else "14-28",
                fragmentDelay = if (base.protocol == AetherProtocol.MASQUE_H2) base.fragmentDelay.ifBlank { "1-4" } else "1-4",
                tlsPreset = if (base.protocol == AetherProtocol.MASQUE_H2) base.tlsPreset else TlsFingerprintPreset.CHROME_DEFAULT,
                scanMode = ScanMode.TURBO,
                customPeer = if (base.protocol == AetherProtocol.MASQUE_H2 &&
                    (base.customPeer !in avoidEndpoints || base.lockPeerNoRescan)) base.customPeer else "",
                h2Peer = if (base.protocol == AetherProtocol.MASQUE_H2 &&
                    (base.h2Peer !in avoidEndpoints || base.lockPeerNoRescan)) base.h2Peer else "",
                torChainMode = TorChainMode.OFF,
                psiphonChainMode = PsiphonChainMode.OFF,
                gephChainMode = GephChainMode.OFF,
                exitLocSpec = singleHopExitLoc,
                startupSecs = 18,
                validateSecs = 8
            ),
            connectBudgetMs = 24_000L
        )
    }

    private fun buildGephLifelineEmergencyStep(
        base: ArenaProfile,
        forceTcpBridges: Boolean = false
    ): CascadeStep {
        val useTcpBridges = base.gephForceTcpBridges || forceTcpBridges
        return CascadeStep(
            id = "step5_geph_lifeline",
            titleFa = if (useTcpBridges) {
                "نجات‌بخش Geph5 روی پل‌های TCP + Fronting چندگانه"
            } else {
                "نجات‌بخش Geph5 با Sosistab3 و Fronting چندگانه"
            },
            titleEn = if (useTcpBridges) {
                "Geph5 Lifeline (Forced TCP Bridges)"
            } else {
                "Geph5 Lifeline + Sosistab3 Multi-Fronting"
            },
            candidateProfile = base.copy(
                protocol = AetherProtocol.GEPH_ONLY,
                gephForceTcpBridges = useTcpBridges,
                torChainMode = TorChainMode.OFF,
                psiphonChainMode = PsiphonChainMode.OFF,
                gephChainMode = GephChainMode.OFF,
                exitLocSpec = ""
            ),
            connectBudgetMs = 45_000L
        )
    }

    private fun buildPsiphonEmergencyStep(base: ArenaProfile): CascadeStep {
        return CascadeStep(
            id = "step6_psiphon_fronted",
            titleFa = "سایفون با CDN Fronting (شرایط اضطراری)",
            titleEn = "Psiphon CDN-Fronted (Emergency Fallback)",
            candidateProfile = base.copy(
                protocol = AetherProtocol.PSIPHON_ONLY,
                psiphonFrontingMode = base.psiphonFrontingMode.ifBlank { "auto" },
                torChainMode = TorChainMode.OFF,
                psiphonChainMode = PsiphonChainMode.OFF,
                gephChainMode = GephChainMode.OFF,
                exitLocSpec = "",
                startupSecs = maxOf(base.startupSecs, 40)
            ),
            connectBudgetMs = 180_000L
        )
    }

    private fun buildTorEmergencyStep(base: ArenaProfile): CascadeStep {
        val bridgeMode = if (base.torManualBridges.isNotBlank()) {
            TorBridgeMode.MANUAL
        } else {
            TorBridgeMode.FORCED_BRIDGES
        }
        return CascadeStep(
            id = "step7_tor_bridges",
            titleFa = "شبکه Tor + پل‌های ضدسانسور Lyrebird",
            titleEn = "Tor + Pluggable Bridges (Deep Blackout)",
            candidateProfile = base.copy(
                protocol = AetherProtocol.TOR_ONLY,
                torBridgeMode = bridgeMode,
                torChainMode = TorChainMode.OFF,
                psiphonChainMode = PsiphonChainMode.OFF,
                gephChainMode = GephChainMode.OFF,
                exitLocSpec = "",
                startupSecs = maxOf(base.startupSecs, 52)
            ),
            connectBudgetMs = 180_000L
        )
    }

    // ========================================================================
    // P1-04: Zero-Idle-Battery Silent Blackhole Watchdog State Machine
    // ========================================================================

    /** Direct has no silent-traffic detector yet. Only recover a stopped engine,
     * with the service's budget retained across watchdog reconnects. */
    internal fun shouldRecoverStoppedDirectEngine(
        watchdogEnabled: Boolean,
        sessionCurrent: Boolean,
        engineRunning: Boolean,
        recoveries: Int
    ): Boolean = watchdogEnabled && sessionCurrent && !engineRunning && recoveries in 0 until 2

    enum class WatchdogAction {
        NONE,
        VERIFY_WITH_PROBE,

        /**
         * `BUG-2026-254`: the recovery budget is spent, but traffic is still asymmetric (apps
         * are sending, nothing is coming back). Previously this returned `NONE` — identical to
         * "everything is fine" — so the loop stopped probing and the UI kept showing CONNECTED
         * over a dead path. Nothing would ever retry, and the only way out was restarting the
         * app. This action is the explicit "we are wedged, say so" signal.
         */
        RECOVERY_EXHAUSTED
    }

    class SilentBlackholeTracker(
        private val windowTicks: Int = 8,
        private val minOutboundBytesTrigger: Long = 12_288L,
        private val maxInboundBytesStall: Long = 512L,
        private val minConnectedWarmupMs: Long = 10_000L,
        private val recoveryCooldownMs: Long = 25_000L,
        private val maxConsecutiveRecoveries: Int = 4
    ) {
        companion object {
            /** First slow-retry delay once the fast budget is exhausted. */
            const val SLOW_RETRY_MIN_MS = 45_000L

            /** Ceiling for the doubling slow-retry ladder. */
            const val SLOW_RETRY_MAX_MS = 5 * 60_000L

            /**
             * How many stalled-path rebuilds a single session may spend before the ladder is
             * considered exhausted (used by the Shroudly-direct loop, which has no per-tick probe).
             */
            const val SLOW_RETRY_MAX_CONSECUTIVE_RECOVERIES = 4
        }

        private val upWindow = LongArray(windowTicks)
        private val downWindow = LongArray(windowTicks)
        private var cursor = 0
        private var filled = 0
        private var cooldownUntilMs = 0L
        var consecutiveRecoveries: Int = 0
            private set

        /**
         * `BUG-2026-254`: slow-retry ladder used once [maxConsecutiveRecoveries] fast rebinds are
         * spent. Doubling backoff, capped, and it never gives up — a dead path must not be able to
         * leave the process idling forever behind a CONNECTED badge.
         */
        private var slowRetryAtMs = 0L
        private var slowRetryIntervalMs = SLOW_RETRY_MIN_MS

        /** True once the fast budget is spent and a slow retry is armed. */
        val isSlowRetryArmed: Boolean get() = slowRetryAtMs > 0L

        /**
         * Arms the next slow retry. Called by the telemetry loop when it observes
         * [WatchdogAction.RECOVERY_EXHAUSTED]; repeated calls keep the same schedule, so a loop
         * ticking every second cannot push the retry out (or trigger it) more often than intended.
         */
        fun armSlowRetry(nowMs: Long) {
            if (slowRetryAtMs > 0L) return
            slowRetryAtMs = nowMs + slowRetryIntervalMs
        }

        /** How long the caller should wait before the next slow retry (test/diagnostics). */
        fun slowRetryIntervalMs(): Long = slowRetryIntervalMs

        /**
         * Returns true at most once per due slot. On firing, the interval doubles up to
         * [SLOW_RETRY_MAX_MS] so a permanently dead ISP path costs a probe every few minutes
         * rather than a reconnect every few seconds.
         */
        fun consumeSlowRetryIfDue(nowMs: Long): Boolean {
            if (slowRetryAtMs <= 0L || nowMs < slowRetryAtMs) return false
            slowRetryAtMs = 0L
            slowRetryIntervalMs = (slowRetryIntervalMs * 2).coerceAtMost(SLOW_RETRY_MAX_MS)
            return true
        }

        /** Healthy traffic (or an explicit reconnect) restarts the whole ladder. */
        fun resetBudget() {
            consecutiveRecoveries = 0
            slowRetryAtMs = 0L
            slowRetryIntervalMs = SLOW_RETRY_MIN_MS
        }

        fun resetWindow() {
            upWindow.fill(0L)
            downWindow.fill(0L)
            cursor = 0
            filled = 0
        }

        fun onRecoveryTriggered(nowMs: Long) {
            consecutiveRecoveries++
            cooldownUntilMs = nowMs + recoveryCooldownMs
            resetWindow()
        }

        fun onProbeSucceeded(nowMs: Long) {
            // Endpoint is alive; back off briefly so we don't re-probe immediately
            cooldownUntilMs = nowMs + 12_000L
            resetWindow()
        }

        fun onTick(
            isConnected: Boolean,
            connectedDurationMs: Long,
            upDeltaBytes: Long,
            downDeltaBytes: Long,
            nowMs: Long
        ): WatchdogAction {
            if (!isConnected) {
                resetWindow()
                return WatchdogAction.NONE
            }

            // Healthy inbound traffic automatically resets consecutive recovery cap, and with it
            // the slow-retry ladder — a path that carries traffic again is not "exhausted".
            if (downDeltaBytes >= 4_096L) {
                consecutiveRecoveries = 0
                slowRetryAtMs = 0L
                slowRetryIntervalMs = SLOW_RETRY_MIN_MS
            }

            // Zero-idle-battery fast path: when apps send nothing, don't accumulate or probe
            if (upDeltaBytes <= 0L && downDeltaBytes <= 0L && filled == 0) {
                return WatchdogAction.NONE
            }

            upWindow[cursor] = upDeltaBytes.coerceAtLeast(0L)
            downWindow[cursor] = downDeltaBytes.coerceAtLeast(0L)
            cursor = (cursor + 1) % windowTicks
            if (filled < windowTicks) filled++

            if (filled < windowTicks) return WatchdogAction.NONE
            if (connectedDurationMs < minConnectedWarmupMs) return WatchdogAction.NONE

            var sumUp = 0L
            var sumDown = 0L
            for (i in 0 until windowTicks) {
                sumUp += upWindow[i]
                sumDown += downWindow[i]
            }
            val asymmetricStall = sumUp >= minOutboundBytesTrigger && sumDown <= maxInboundBytesStall

            // Budget exhausted while the path is *still* asymmetric: do not pretend the path is
            // healthy. Escalation (instead of another silent `NONE`) is what makes the difference
            // between "the tunnel recovers" and "the user has to force-stop the app".
            if (consecutiveRecoveries >= maxConsecutiveRecoveries) {
                if (!asymmetricStall) return WatchdogAction.NONE
                // Arm the ladder *here* rather than trusting the caller to do it: the whole point
                // of this branch is that the previously silent case must become observable, and a
                // caller that forgot to arm would restore the original bug.
                armSlowRetry(nowMs)
                return WatchdogAction.RECOVERY_EXHAUSTED
            }
            if (nowMs < cooldownUntilMs) return WatchdogAction.NONE

            return if (asymmetricStall) WatchdogAction.VERIFY_WITH_PROBE else WatchdogAction.NONE
        }
    }

    // =========================================================================
    // Deep Network Observatory -> Bespoke Profile Synthesizer
    // =========================================================================

    fun stageLabelsFor(stageCode: String): Pair<String, String> = when (stageCode) {
        "dns_ipv6" -> "۱/۶ بررسی سلامت DNS و مسیر واقعی IPv6..." to "1/6 Checking DNS integrity & native IPv6..."
        "quic_masque" -> "۲/۶ پویش چندموجی ساب‌نت‌ها و پورت‌های QUIC v1/v2..." to "2/6 Probing multi-subnet QUIC v1/v2 MASQUE edges..."
        "wireguard_noize" -> "۳/۶ تست هندشیک و پورت‌های WireGuard + AetherNoize..." to "3/6 Testing WireGuard ports & AetherNoize presets..."
        "tls_fragment" -> "۴/۶ کالیبراسیون فرگمنت TLS 1.3 در برابر فیلترینگ SNI..." to "4/6 Calibrating TLS 1.3 fragmentation against SNI DPI..."
        "burst_mtu" -> "۵/۶ سنجش پکت‌لاس رگباری، نوسان پینگ و سقف امن MTU..." to "5/6 Measuring burst packet loss, jitter & Path MTU..."
        "done" -> "۶/۶ تحلیل کامل شد • کانفیگ‌های اختصاصی خط شما آماده است" to "6/6 Scan complete • Tailored configs synthesized"
        else -> "در حال رصد هوشمند شبکه..." to "Scanning network characteristics..."
    }

    fun parseSmartScanPoll(
        rawPollJson: String,
        networkLabel: String,
        packMode: Boolean
    ): SmartNetworkScanState? {
        val root = runCatching { Json.parseToJsonElement(rawPollJson).jsonObject }.getOrNull() ?: return null
        val running = root["running"]?.jsonPrimitive?.booleanOrNull ?: false
        val completed = root["completed"]?.jsonPrimitive?.booleanOrNull ?: false
        val deepMode = root["deep_mode"]?.jsonPrimitive?.booleanOrNull ?: true
        val stageNum = root["stage_num"]?.jsonPrimitive?.intOrNull ?: 1
        val totalStages = root["total_stages"]?.jsonPrimitive?.intOrNull ?: 6
        val progress = root["progress_percent"]?.jsonPrimitive?.intOrNull ?: 0
        val stageCode = root["stage_code"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val error = root["error"]?.jsonPrimitive?.contentOrNull.orEmpty()

        val findingsFa = root["findings_fa"]?.jsonArray
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }
            .orEmpty()
        val findingsEn = root["findings_en"]?.jsonArray
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }
            .orEmpty()
        val (labelFa, labelEn) = stageLabelsFor(stageCode)

        val reportObj = root["report"]?.takeIf { it !is JsonNull }?.jsonObject
        if (completed && reportObj != null) {
            return synthesizeSmartProfilesFromReport(
                report = reportObj,
                networkLabel = networkLabel,
                deepMode = deepMode,
                packMode = packMode,
                findingsFa = findingsFa,
                findingsEn = findingsEn
            )
        }

        return SmartNetworkScanState(
            running = running,
            completed = completed,
            deepMode = deepMode,
            packMode = packMode,
            stageNum = stageNum,
            totalStages = totalStages,
            progressPercent = progress,
            stageLabelFa = labelFa,
            stageLabelEn = labelEn,
            findingsFa = findingsFa,
            findingsEn = findingsEn,
            networkLabel = networkLabel,
            error = error
        )
    }

    fun synthesizeSmartProfiles(
        rawReportJson: String,
        networkLabel: String,
        packMode: Boolean,
        deepMode: Boolean = true
    ): SmartNetworkScanState {
        val report = runCatching { Json.parseToJsonElement(rawReportJson).jsonObject }.getOrNull()
            ?: return SmartNetworkScanState(
                running = false,
                completed = false,
                deepMode = deepMode,
                packMode = packMode,
                networkLabel = networkLabel,
                error = "Invalid scan report"
            )
        return synthesizeSmartProfilesFromReport(
            report = report,
            networkLabel = networkLabel,
            deepMode = deepMode,
            packMode = packMode,
            findingsFa = emptyList(),
            findingsEn = emptyList()
        )
    }

    private fun parsePeerList(arr: JsonArray?): List<Pair<String, Long>> {
        if (arr == null) return emptyList()
        return arr.mapNotNull { elem ->
            val obj = elem.jsonObject
            val ep = obj["endpoint"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            val rtt = obj["rtt_ms"]?.jsonPrimitive?.longOrNull ?: 0L
            if (ep.isNotEmpty()) ep to rtt.coerceAtLeast(1L) else null
        }
    }

    private fun compactNetworkTag(networkLabel: String): String {
        val cleaned = networkLabel
            .replace("Mobile •", "")
            .replace("Wi-Fi •", "Wi-Fi ")
            .trim()
        return when {
            cleaned.isBlank() || cleaned.equals("Unknown Link", ignoreCase = true) -> "Arena"
            cleaned.length > 16 -> cleaned.take(16).trim()
            else -> cleaned
        }
    }

    private fun synthesizeSmartProfilesFromReport(
        report: JsonObject,
        networkLabel: String,
        deepMode: Boolean,
        packMode: Boolean,
        findingsFa: List<String>,
        findingsEn: List<String>
    ): SmartNetworkScanState {
        val udpOk = report["udp_ok"]?.jsonPrimitive?.booleanOrNull ?: false
        val wgOk = report["wg_ok"]?.jsonPrimitive?.booleanOrNull ?: false
        val wgCryptoVerified = report["wg_crypto_verified"]?.jsonPrimitive?.booleanOrNull ?: false
        val bestWgNoizeRaw = report["best_wg_noize"]?.jsonPrimitive?.contentOrNull ?: "firewall"
        val tcpOk = report["tcp_ok"]?.jsonPrimitive?.booleanOrNull ?: false
        val plainTlsBlocked = report["plain_tls_blocked"]?.jsonPrimitive?.booleanOrNull ?: false
        val fragSize = report["recommended_frag_size"]?.jsonPrimitive?.contentOrNull?.ifBlank { "10-28" } ?: "10-28"
        val fragDelay = report["recommended_frag_delay"]?.jsonPrimitive?.contentOrNull?.ifBlank { "1-4" } ?: "1-4"
        val quicV2Pref = report["quic_v2_preferred"]?.jsonPrimitive?.booleanOrNull ?: true
        val quicV1Throttled = report["quic_v1_throttled"]?.jsonPrimitive?.booleanOrNull ?: false
        val dnsPoisoned = report["dns_poisoned"]?.jsonPrimitive?.booleanOrNull ?: false
        val ipv6E2e = report["ipv6_e2e"]?.jsonPrimitive?.booleanOrNull ?: false
        val burstLoss = (report["burst_loss_percent"]?.jsonPrimitive?.intOrNull ?: 0).coerceIn(0, 100)
        val jitterMs = (report["jitter_ms"]?.jsonPrimitive?.longOrNull ?: 0L).coerceAtLeast(0L)
        val safeMtu = (report["safe_mtu"]?.jsonPrimitive?.intOrNull ?: 1280).coerceIn(1120, 1500)
        val elapsedMs = (report["elapsed_ms"]?.jsonPrimitive?.longOrNull ?: 0L).coerceAtLeast(0L)

        val masquePeers = parsePeerList(report["masque_peers"]?.jsonArray)
        val wgPeers = parsePeerList(report["wg_peers"]?.jsonArray)
        val tcpPeers = parsePeerList(report["tcp_peers"]?.jsonArray)

        val tag = compactNetworkTag(networkLabel)
        // A scanned profile is *saved* and used later, so a family choice here outlives the
        // measurement that produced it — which is why a negative measurement must not be
        // written into it as policy.
        //
        // BUG-2026-150: anything short of a proven IPv6 end-to-end path is `AUTO`, not
        // `IPV4`.
        //
        // This used to be `else IPV4`, on the reading that a failed IPv6 probe means "this
        // network has no IPv6". It does not only mean that: the probe can fail because the
        // path it took was filtered, which on a carrier where IPv4 is the *trap* (both
        // families open, IPv4 completes the handshake and then carries nothing) is the
        // common case. And the damage is permanent in a way that a measurement is not:
        // these profiles are saved and used later, while `buildCascadeSteps` deliberately
        // leaves a pinned `IPV4` alone because it reads a pin as the user's decision. So a
        // scan could pin `IPV4` on the trapped family and the automatic path would then have
        // no way out — the exact complaint this whole line of work started from.
        //
        // A negative result here is not evidence, so it must not be written down as policy.
        // `AUTO` lets the sense layer decide at connect time and lets the trap learner
        // override it. A positive result is evidence and still yields `DUAL`.
        val ipStack = if (ipv6E2e) IpStackMode.DUAL else IpStackMode.AUTO
        val rescanMode = if (burstLoss >= 20) ScanMode.VERIFIED else ScanMode.BALANCED
        val calibratedWgNoize = when (bestWgNoizeRaw.lowercase()) {
            "light" -> NoizeProfile.LIGHT
            "aggressive" -> NoizeProfile.AGGRESSIVE
            else -> NoizeProfile.FIREWALL
        }

        val pool = mutableListOf<SmartScanCandidatePreview>()

        // 1. MASQUE H3 (QUIC UDP) Candidate
        if (udpOk && masquePeers.isNotEmpty()) {
            val (bestEp, bestRtt) = masquePeers.first()
            val port = bestEp.substringAfterLast(':', "443").toIntOrNull() ?: 443
            val chosenNoize = when {
                port != 443 || quicV1Throttled || burstLoss >= 20 -> NoizeProfile.FIREWALL
                burstLoss in 8..19 -> NoizeProfile.LIGHT
                else -> NoizeProfile.OFF
            }
            val rawScore = 98 -
                ((bestRtt - 45L).coerceAtLeast(0L) / 14L).toInt().coerceAtMost(22) -
                (burstLoss * 3 / 5) -
                (jitterMs / 18L).toInt().coerceAtMost(8)

            val reasonFa = buildString {
                append("گیت‌وی تمیز $bestEp با پینگ ${bestRtt}ms")
                if (quicV2Pref) append(" • اوپنر QUIC v2 فعال")
                if (burstLoss == 0) append(" • بدون پکت‌لاس رگباری")
                else append(" • پکت‌لاس ${burstLoss}%")
            }
            val reasonEn = buildString {
                append("Verified clean edge $bestEp (${bestRtt}ms)")
                if (quicV2Pref) append(" • QUIC v2 opener")
                append(" • ${burstLoss}% burst loss")
            }

            pool.add(
                SmartScanCandidatePreview(
                    profile = ArenaProfile(
                        name = "⚡ $tag • MASQUE H3",
                        protocol = AetherProtocol.MASQUE_H3,
                        customPeer = bestEp,
                        quicV2Opener = quicV2Pref,
                        noizeProfile = chosenNoize,
                        scanMode = rescanMode,
                        ipStack = ipStack,
                        quickReconnect = true,
                        lockPeerNoRescan = false,
                        domesticIrDirect = true
                    ),
                    roleBadgeFa = "سرعت و استریم روزمره",
                    roleBadgeEn = "Low-Latency & HD Stream",
                    score = rawScore.coerceIn(52, 99),
                    measuredRttMs = bestRtt,
                    reasonFa = reasonFa,
                    reasonEn = reasonEn
                )
            )
        }

        // 2. WireGuard + Calibrated AetherNoize Candidate
        if (wgOk && wgPeers.isNotEmpty()) {
            val (bestWgEp, wgRtt) = wgPeers.first()
            val wgNoize = calibratedWgNoize
            val base = if (wgCryptoVerified) 96 else 89
            val rawScore = base -
                ((wgRtt - 45L).coerceAtLeast(0L) / 14L).toInt().coerceAtMost(22) -
                (burstLoss / 2)

            val noizeLabel = wgNoize.cliValue ?: "firewall"
            pool.add(
                SmartScanCandidatePreview(
                    profile = ArenaProfile(
                        name = "🛡 $tag • WG Noize ($noizeLabel)",
                        protocol = AetherProtocol.WIREGUARD,
                        customPeer = bestWgEp,
                        wgPeer = bestWgEp,
                        noizeProfile = wgNoize,
                        wgKeepaliveSecs = if (burstLoss >= 15) 10 else 15,
                        scanMode = rescanMode,
                        ipStack = ipStack,
                        quickReconnect = true,
                        lockPeerNoRescan = false,
                        domesticIrDirect = true
                    ),
                    roleBadgeFa = "مقاوم در برابر فیلترینگ UDP",
                    roleBadgeEn = "Obfuscated WireGuard",
                    score = rawScore.coerceIn(50, 98),
                    measuredRttMs = wgRtt,
                    reasonFa = if (wgCryptoVerified) {
                        "هندشیک واقعی WireGuard روی $bestWgEp (${wgRtt}ms) با مبهم‌ساز $noizeLabel"
                    } else {
                        "پورت باز رنج WireGuard روی $bestWgEp (${wgRtt}ms) با پروفایل $noizeLabel"
                    },
                    reasonEn = if (wgCryptoVerified) {
                        "Cryptographically verified WG handshake at $bestWgEp (${wgRtt}ms, Noize=$noizeLabel)"
                    } else {
                        "Clean WG subnet edge $bestWgEp (${wgRtt}ms, Noize=$noizeLabel)"
                    }
                )
            )
        }

        // 3. MASQUE H2 (TCP/TLS + Calibrated Fragmentation) Candidate
        if (tcpOk && tcpPeers.isNotEmpty()) {
            val (bestTcpEp, tcpRtt) = tcpPeers.first()
            // Promote TCP H2 automatically when UDP is blocked or suffers heavy ISP burst drops
            val base = if (!udpOk || burstLoss >= 35) 96 else 90
            val rawScore = base -
                ((tcpRtt - 55L).coerceAtLeast(0L) / 15L).toInt().coerceAtMost(20)

            pool.add(
                SmartScanCandidatePreview(
                    profile = ArenaProfile(
                        name = if (plainTlsBlocked) {
                            "🔒 $tag • H2 Fragment ($fragSize)"
                        } else {
                            "🌐 $tag • MASQUE H2 (TCP)"
                        },
                        protocol = AetherProtocol.MASQUE_H2,
                        customPeer = bestTcpEp,
                        h2Peer = bestTcpEp,
                        fragmentEnabled = true,
                        fragmentSize = fragSize,
                        fragmentDelay = fragDelay,
                        scanMode = ScanMode.BALANCED,
                        ipStack = ipStack,
                        quickReconnect = true,
                        lockPeerNoRescan = false,
                        domesticIrDirect = true
                    ),
                    roleBadgeFa = "عبور بدون ریزش از DPI",
                    roleBadgeEn = "Lossless TCP + TLS Fragment",
                    score = rawScore.coerceIn(55, 98),
                    measuredRttMs = tcpRtt,
                    reasonFa = if (plainTlsBlocked) {
                        "فیلترینگ SNI روی این خط فعال است؛ سایز فرگمنت $fragSize (تأخیر $fragDelay ms) تست را روی $bestTcpEp با موفقیت رد کرد"
                    } else {
                        "حمل‌کننده پایدار HTTP/2 روی $bestTcpEp (${tcpRtt}ms) با فرگمنت پیشگیرانه $fragSize بدون پکت‌لاس UDP"
                    },
                    reasonEn = if (plainTlsBlocked) {
                        "Active SNI DPI bypassed using calibrated TLS fragment $fragSize (${fragDelay}ms) via $bestTcpEp"
                    } else {
                        "Lossless HTTP/2 carrier at $bestTcpEp (${tcpRtt}ms) with $fragSize TLS split"
                    }
                )
            )
        }

        // 4. Two-Hop Multi-Subnet Resilience Candidate (MASQUE-in-MASQUE or Gool H2)
        if (udpOk && masquePeers.size >= 2 && burstLoss < 40) {
            val (outerEp, outerRtt) = masquePeers[0]
            val (innerEp, innerRtt) = masquePeers[1]
            val estRtt = outerRtt + (innerRtt / 2L)
            val rawScore = (86 - (burstLoss / 2)).coerceIn(50, 89)
            pool.add(
                SmartScanCandidatePreview(
                    profile = ArenaProfile(
                        name = "⛓ $tag • Two-Hop MiM",
                        protocol = AetherProtocol.MASQUE_IN_MASQUE,
                        customPeer = outerEp,
                        mimOuterPeer = outerEp,
                        mimInnerPeer = innerEp,
                        quicV2Opener = quicV2Pref,
                        scanMode = ScanMode.BALANCED,
                        ipStack = ipStack,
                        quickReconnect = true,
                        lockPeerNoRescan = false,
                        domesticIrDirect = true
                    ),
                    roleBadgeFa = "امنیت دوپله‌ای با ۲ ساب‌نت مجزا",
                    roleBadgeEn = "Dual-Subnet Two-Hop",
                    score = rawScore,
                    measuredRttMs = estRtt,
                    reasonFa = "زنجیره دوپله‌ای روی دو ساب‌نت مستقل ($outerEp ← $innerEp) برای پایداری و حریم خصوصی مضاعف",
                    reasonEn = "Two-hop chain across distinct clean subnets ($outerEp -> $innerEp)"
                )
            )
        } else if (wgPeers.size >= 2) {
            val (outerWg, outerRtt) = wgPeers[0]
            val (innerWg, innerRtt) = wgPeers[1]
            val estRtt = outerRtt + (innerRtt / 2L)
            val rawScore = (86 - (burstLoss / 2)).coerceIn(52, 89)
            pool.add(
                SmartScanCandidatePreview(
                    profile = ArenaProfile(
                        name = "⛓ $tag • Gool WiW Two-Hop",
                        protocol = AetherProtocol.GOOL_CLASSIC,
                        wiwOuterPeer = outerWg,
                        wiwInnerPeer = innerWg,
                        noizeProfile = calibratedWgNoize,
                        scanMode = ScanMode.BALANCED,
                        ipStack = ipStack,
                        quickReconnect = true,
                        lockPeerNoRescan = false,
                        domesticIrDirect = true
                    ),
                    roleBadgeFa = "دوپله‌ای Gool با ۲ گیت‌وی مجزا",
                    roleBadgeEn = "Two-Hop Gool WiW",
                    score = rawScore,
                    measuredRttMs = estRtt,
                    reasonFa = "زنجیره دوپله‌ای Gool روی دو گیت‌وی مستقل ($outerWg ← $innerWg)",
                    reasonEn = "Two-hop Gool chain across distinct WireGuard edges ($outerWg -> $innerWg)"
                )
            )
        } else if (tcpOk && tcpPeers.isNotEmpty()) {
            val (outerTcpEp, tcpRtt) = tcpPeers.first()
            val innerWgHint = wgPeers
                .firstOrNull { it.first.substringBeforeLast(':') != outerTcpEp.substringBeforeLast(':') }
                ?.first
                .orEmpty()
            pool.add(
                SmartScanCandidatePreview(
                    profile = ArenaProfile(
                        name = "⛓ $tag • Gool H2 Two-Hop",
                        protocol = AetherProtocol.GOOL,
                        masqueUseH2ForMultiHop = true,
                        customPeer = outerTcpEp,
                        goolInnerPeer = innerWgHint,
                        fragmentEnabled = true,
                        fragmentSize = fragSize,
                        fragmentDelay = fragDelay,
                        scanMode = ScanMode.BALANCED,
                        ipStack = ipStack,
                        quickReconnect = true,
                        lockPeerNoRescan = false,
                        domesticIrDirect = true
                    ),
                    roleBadgeFa = "دوپله‌ای پایدار روی TCP",
                    roleBadgeEn = "Two-Hop over HTTP/2",
                    score = 84,
                    measuredRttMs = (tcpRtt * 3L) / 2L,
                    reasonFa = "تونل دوپله‌ای Gool روی HTTP/2 + فرگمنت $fragSize برای دور زدن محدودیت سنگین UDP",
                    reasonEn = "Two-hop Gool over fragmented HTTP/2 ($fragSize) when UDP is restricted"
                )
            )
        }

        // 5. Severe Censorship / Complete Edge Block Emergency Fallback
        if (pool.isEmpty()) {
            pool.add(
                SmartScanCandidatePreview(
                    profile = ArenaProfile(
                        name = "🆘 $tag • Psiphon Emergency",
                        protocol = AetherProtocol.PSIPHON_ONLY,
                        psiphonFrontingMode = "auto",
                        domesticIrDirect = true
                    ),
                    roleBadgeFa = "گذر اضطراری در قطع کامل لبه‌ها",
                    roleBadgeEn = "Severe Censorship Fallback",
                    score = 72,
                    measuredRttMs = 0L,
                    reasonFa = "لبه‌های مستقیم کلودفلر پاسخ ندادند؛ حالت Domain Fronting سایفون برای شرایط محدودیت شدید ساخته شد",
                    reasonEn = "Direct Cloudflare edges unreachable; configured Psiphon Domain Fronting fallback"
                )
            )
            if (packMode) {
                pool.add(
                    SmartScanCandidatePreview(
                        profile = ArenaProfile(
                            name = "🛡️ $tag • Geph5 Lifeline",
                            protocol = AetherProtocol.GEPH_ONLY,
                            gephForceTcpBridges = !udpOk || burstLoss >= NetworkCacheStore.HEAVY_UDP_LOSS_THRESHOLD_PERCENT,
                            domesticIrDirect = true
                        ),
                        roleBadgeFa = "نجات‌بخش Sosistab3 + Fronting چندگانه",
                        roleBadgeEn = "Geph5 Sosistab3 Multi-Fronting",
                        score = 70,
                        measuredRttMs = 0L,
                        reasonFa = "حامل مستقل Geph5 با ۴ مسیر Domain Fronting هم‌زمان برای زمان مسدودی کامل کلودفلر",
                        reasonEn = "Independent Geph5 Sosistab3 carrier with 4-way PriorityRace broker fronting"
                    )
                )
                pool.add(
                    SmartScanCandidatePreview(
                        profile = ArenaProfile(
                            name = "🧅 $tag • Tor Bridges",
                            protocol = AetherProtocol.TOR_ONLY,
                            torBridgeMode = TorBridgeMode.FORCED_BRIDGES,
                            domesticIrDirect = true
                        ),
                        roleBadgeFa = "پل‌های مبهم‌سازی Tor",
                        roleBadgeEn = "Tor Pluggable Bridges",
                        score = 68,
                        measuredRttMs = 0L,
                        reasonFa = "اتصال جایگزین از طریق پل‌های obfs4/webtunnel در صورت مسدودی کامل",
                        reasonEn = "Alternative Tor obfs4/webtunnel bridge profile"
                    )
                )
            }
        }

        val sorted = pool.sortedWith(
            compareByDescending<SmartScanCandidatePreview> { it.score }
                .thenBy { if (it.measuredRttMs > 0L) it.measuredRttMs else Long.MAX_VALUE }
        )

        val selected: List<SmartScanCandidatePreview> = if (!packMode) {
            listOf(
                sorted.first().copy(
                    roleBadgeFa = "بهترین کانفیگ طلایی خط شما",
                    roleBadgeEn = "#1 Golden Config for Your Line"
                )
            )
        } else {
            val picked = mutableListOf<SmartScanCandidatePreview>()
            val primary = sorted.first().copy(
                roleBadgeFa = "۱. کانفیگ طلایی و اصلی خط",
                roleBadgeEn = "#1 Primary Golden Config"
            )
            picked.add(primary)

            // #2: Prefer an alternate carrier family (e.g. TCP H2 if #1 is UDP, or UDP if #1 is TCP)
            val primaryIsTcp = primary.profile.protocol == AetherProtocol.MASQUE_H2 ||
                primary.profile.masqueUseH2ForMultiHop
            val second = sorted.drop(1).firstOrNull { cand ->
                val candIsTcp = cand.profile.protocol == AetherProtocol.MASQUE_H2 ||
                    cand.profile.masqueUseH2ForMultiHop
                candIsTcp != primaryIsTcp && cand.profile.protocol != primary.profile.protocol
            } ?: sorted.drop(1).firstOrNull { it.profile.protocol != primary.profile.protocol }

            if (second != null) {
                picked.add(
                    second.copy(
                        roleBadgeFa = "۲. جایگزین ضدسانسور (حمل‌کننده مکمل)",
                        roleBadgeEn = "#2 Anti-DPI Alternate Carrier"
                    )
                )
            }

            // #3: Prefer a 2-hop resilience config or remaining distinct protocol
            val third = sorted.firstOrNull { cand ->
                cand.profile.protocol != primary.profile.protocol &&
                    cand.profile.protocol != second?.profile?.protocol &&
                    (cand.profile.protocol == AetherProtocol.MASQUE_IN_MASQUE ||
                        cand.profile.protocol == AetherProtocol.GOOL ||
                        cand.profile.protocol == AetherProtocol.WIREGUARD)
            } ?: sorted.firstOrNull { cand ->
                picked.none { it.profile.protocol == cand.profile.protocol }
            }

            if (third != null && picked.size < 3) {
                picked.add(
                    third.copy(
                        roleBadgeFa = "۳. بک‌آپ پایدار / دوپله‌ای",
                        roleBadgeEn = "#3 Resilient Backup"
                    )
                )
            }
            picked
        }

        val summaryFa = buildString {
            append(if (udpOk) "UDP باز" else "UDP مسدود")
            append(" • ")
            append(if (tcpOk) "TCP/TLS باز" else "TCP محدود")
            if (plainTlsBlocked) append(" (فیلتر SNI فعال → Fragment $fragSize)")
            if (dnsPoisoned) append(" • DNS مسموم")
            if (udpOk) append(" • پکت‌لاس $burstLoss%")
            append(" • MTU امن $safeMtu")
        }
        val summaryEn = buildString {
            append(if (udpOk) "UDP Open" else "UDP Blocked")
            append(" • ")
            append(if (tcpOk) "TCP/TLS Open" else "TCP Restricted")
            if (plainTlsBlocked) append(" (SNI DPI -> Fragment $fragSize)")
            if (dnsPoisoned) append(" • DNS Hijacked")
            if (udpOk) append(" • Loss $burstLoss%")
            append(" • Safe MTU $safeMtu")
        }

        val (doneFa, doneEn) = stageLabelsFor("done")
        return SmartNetworkScanState(
            running = false,
            completed = true,
            deepMode = deepMode,
            packMode = packMode,
            stageNum = 6,
            totalStages = 6,
            progressPercent = 100,
            stageLabelFa = doneFa,
            stageLabelEn = doneEn,
            findingsFa = findingsFa,
            findingsEn = findingsEn,
            networkLabel = networkLabel,
            summaryFa = summaryFa,
            summaryEn = summaryEn,
            udpReachable = udpOk,
            tcpReachable = tcpOk,
            wgReachable = wgOk,
            plainTlsBlocked = plainTlsBlocked,
            dnsPoisoned = dnsPoisoned,
            ipv6Reachable = ipv6E2e,
            burstLossPercent = burstLoss,
            recommendedMtu = safeMtu,
            elapsedMs = elapsedMs,
            candidates = selected
        )
    }

    sealed class SplitTunnelApplicationPlan {
        data class DisallowApps(val packages: List<String>) : SplitTunnelApplicationPlan()
        data class AllowOnlyApps(val packages: List<String>) : SplitTunnelApplicationPlan()
        data class InvalidEmptyAllowList(
            val messageFa: String,
            val messageEn: String
        ) : SplitTunnelApplicationPlan() {
            fun message(lang: AppLanguage): String =
                if (lang == AppLanguage.PERSIAN) messageFa else messageEn
        }
    }

    /**
     * Pure, loop-safe Split-Tunnel resolver shared by all three engines (`Aether`, `Shroudly`, `VLESS`).
     *
     * Guarantees:
     * 1. `selfPackage` (`com.arena.vpn`) is NEVER routed into `tun0` under any mode.
     * 2. In [SplitTunnelMode.ONLY_SELECTED], if zero *currently installed* non-self apps remain
     *    (either empty selection or all selected apps were uninstalled), returns
     *    [SplitTunnelApplicationPlan.InvalidEmptyAllowList] instead of silently falling back to
     *    routing 100% of device traffic (or leaving `VpnService.Builder` unrestricted so `selfPackage` loops).
     */
    fun resolveSplitTunnelPlan(
        mode: SplitTunnelMode,
        selfPackage: String,
        selectedApps: Collection<String>,
        isPackageInstalled: (String) -> Boolean
    ): SplitTunnelApplicationPlan {
        val cleanSelf = selfPackage.trim()
        val sanitizedTargets = selectedApps
            .asSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != cleanSelf }
            .distinct()
            .toList()

        return when (mode) {
            SplitTunnelMode.ALL_APPS -> {
                SplitTunnelApplicationPlan.DisallowApps(listOf(cleanSelf))
            }
            SplitTunnelMode.BYPASS_SELECTED -> {
                val installedBypasses = sanitizedTargets.filter(isPackageInstalled)
                SplitTunnelApplicationPlan.DisallowApps(listOf(cleanSelf) + installedBypasses)
            }
            SplitTunnelMode.ONLY_SELECTED -> {
                val installedAllowed = sanitizedTargets.filter(isPackageInstalled)
                if (installedAllowed.isEmpty()) {
                    SplitTunnelApplicationPlan.InvalidEmptyAllowList(
                        messageFa = "در حالت «فقط برنامه‌های انتخابی» هیچ برنامه نصب‌شده‌ای انتخاب نشده است؛ لطفاً حداقل یک برنامه را انتخاب کنید.",
                        messageEn = "Split Tunnel is set to 'Only Selected Apps', but no installed app is selected. Please select at least one app."
                    )
                } else {
                    SplitTunnelApplicationPlan.AllowOnlyApps(installedAllowed)
                }
            }
        }
    }

    fun isSystemAlwaysOnVpnAction(action: String?): Boolean =
        action == "android.net.VpnService"

    internal val DIAG_MID_SNI_TCP_TARGETS = listOf(
        "162.159.198.2:443",
        "162.159.199.87:443",
        "162.159.192.1:4443",
        "104.18.0.6:8443",
        "172.64.0.6:2053",
        "188.114.98.224:443"
    )

    /**
     * Builds a valid RFC 8446 TLS 1.3 ClientHello split into tiny multi-record TLS chunks
     * (`maxChunkBytes = 8` by default) so the SNI hostname is guaranteed to be sliced across
     * multiple TLS record headers (`0x16 0x03 0x01`) rather than exposed contiguously in a single record.
     */
    internal fun buildMultiRecordFragmentedTls13ClientHello(
        sni: String = "speed.cloudflare.com",
        maxChunkBytes: Int = 8,
        seed: Long = 0x51A7E29BC3D4F1L
    ): List<ByteArray> {
        val host = sni.trim().toByteArray(Charsets.US_ASCII)
        val chunkLimit = maxChunkBytes.coerceIn(4, 32)
        val randomBytes = ByteArray(32) { i ->
            ((seed * 6364136223846793005L + i * 17L) ushr 16).toByte()
        }

        val exts = java.io.ByteArrayOutputStream(128)
        // 1. server_name (0x0000)
        val sniListLen = host.size + 3
        val sniExtLen = sniListLen + 2
        exts.write(byteArrayOf(0x00, 0x00))
        exts.write(byteArrayOf(((sniExtLen ushr 8) and 0xff).toByte(), (sniExtLen and 0xff).toByte()))
        exts.write(byteArrayOf(((sniListLen ushr 8) and 0xff).toByte(), (sniListLen and 0xff).toByte()))
        exts.write(0x00)
        exts.write(byteArrayOf(((host.size ushr 8) and 0xff).toByte(), (host.size and 0xff).toByte()))
        exts.write(host)

        // 2. supported_groups (0x000a): x25519, secp256r1
        exts.write(byteArrayOf(0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17))
        // 3. signature_algorithms (0x000d)
        exts.write(byteArrayOf(0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01))
        // 4. supported_versions (0x002b): TLS 1.3 (0x0304)
        exts.write(byteArrayOf(0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04))
        // 5. key_share (0x0033): x25519 basepoint [9, 0, ..., 0]
        exts.write(byteArrayOf(0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20))
        val pubkey = ByteArray(32).also { it[0] = 9 }
        exts.write(pubkey)

        val extBytes = exts.toByteArray()
        val body = java.io.ByteArrayOutputStream(64 + extBytes.size)
        body.write(byteArrayOf(0x03, 0x03)) // legacy_version TLS 1.2
        body.write(randomBytes)
        body.write(0x00) // legacy_session_id len = 0
        body.write(byteArrayOf(0x00, 0x04, 0x13, 0x01, 0x13, 0x03)) // AES_128_GCM, CHACHA20_POLY1305
        body.write(byteArrayOf(0x01, 0x00)) // null compression
        body.write(byteArrayOf(((extBytes.size ushr 8) and 0xff).toByte(), (extBytes.size and 0xff).toByte()))
        body.write(extBytes)

        val bodyBytes = body.toByteArray()
        val hs = ByteArray(4 + bodyBytes.size)
        hs[0] = 0x01 // ClientHello
        hs[1] = ((bodyBytes.size ushr 16) and 0xff).toByte()
        hs[2] = ((bodyBytes.size ushr 8) and 0xff).toByte()
        hs[3] = (bodyBytes.size and 0xff).toByte()
        System.arraycopy(bodyBytes, 0, hs, 4, bodyBytes.size)

        val records = ArrayList<ByteArray>((hs.size + chunkLimit - 1) / chunkLimit)
        var offset = 0
        while (offset < hs.size) {
            val len = minOf(chunkLimit, hs.size - offset)
            val rec = ByteArray(5 + len)
            rec[0] = 0x16
            rec[1] = 0x03
            rec[2] = 0x01
            rec[3] = ((len ushr 8) and 0xff).toByte()
            rec[4] = (len and 0xff).toByte()
            System.arraycopy(hs, offset, rec, 5, len)
            records.add(rec)
            offset += len
        }
        return records
    }

    /**
     * Concurrent multi-port Cloudflare Anycast TCP probe using true 8-byte mid-SNI TLS record
     * fragmentation. Protects Auto-Pilot against false `cloudflare_edge_reachable = false`
     * verdicts on high-RTT / SNI-filtered Iranian links (`Log-5` `1,165ms–1,596ms` edges).
     */
    fun probeCloudflareTcpMidSniFragmented(
        timeoutMs: Long = 1_850L,
        targets: List<String> = DIAG_MID_SNI_TCP_TARGETS,
        sni: String = "speed.cloudflare.com",
        protectTcp: ((Socket) -> Unit)? = null
    ): Pair<String, Long>? {
        if (targets.isEmpty() || timeoutMs <= 0L) return null
        val budget = timeoutMs.coerceIn(300L, 4_000L).toInt()
        val winner = AtomicReference<Pair<String, Long>?>(null)
        val doneLatch = CountDownLatch(1)
        val remaining = java.util.concurrent.atomic.AtomicInteger(targets.size)

        for ((idx, endpoint) in targets.withIndex()) {
            val sep = endpoint.lastIndexOf(':')
            if (sep <= 0 || sep >= endpoint.lastIndex) {
                if (remaining.decrementAndGet() == 0) doneLatch.countDown()
                continue
            }
            val host = endpoint.substring(0, sep)
            val port = endpoint.substring(sep + 1).toIntOrNull()
            if (port == null || port !in 1..65535) {
                if (remaining.decrementAndGet() == 0) doneLatch.countDown()
                continue
            }

            Thread({
                val startedNs = System.nanoTime()
                try {
                    Socket().use { sock ->
                        protectTcp?.invoke(sock)
                        sock.tcpNoDelay = true
                        sock.soTimeout = budget
                        sock.connect(InetSocketAddress(host, port), budget)
                        if (winner.get() != null) return@use
                        val records = buildMultiRecordFragmentedTls13ClientHello(
                            sni = sni,
                            maxChunkBytes = 8,
                            seed = System.nanoTime() xor (idx.toLong() * 7919L)
                        )
                        val out = sock.getOutputStream()
                        for ((rIdx, rec) in records.withIndex()) {
                            if (winner.get() != null) return@use
                            out.write(rec)
                            out.flush()
                            if (rIdx < 8) {
                                try {
                                    Thread.sleep(2L)
                                } catch (_: InterruptedException) {
                                    return@use
                                }
                            }
                        }
                        val inp = sock.getInputStream()
                        val hdr = ByteArray(5)
                        var readTotal = 0
                        while (readTotal < 5) {
                            val n = inp.read(hdr, readTotal, 5 - readTotal)
                            if (n <= 0) break
                            readTotal += n
                        }
                        if (readTotal == 5 && hdr[0] == 0x16.toByte() && hdr[1] == 0x03.toByte()) {
                            val rttMs = ((System.nanoTime() - startedNs) / 1_000_000L).coerceAtLeast(1L)
                            if (winner.compareAndSet(null, endpoint to rttMs)) {
                                doneLatch.countDown()
                            }
                        }
                    }
                } catch (_: Throwable) {
                } finally {
                    if (remaining.decrementAndGet() == 0) {
                        doneLatch.countDown()
                    }
                }
            }, "arena-cf-midsni-probe-$idx").apply {
                isDaemon = true
                start()
            }
        }

        runCatching { doneLatch.await(budget.toLong() + 80L, TimeUnit.MILLISECONDS) }
        return winner.get()
    }

    /**
     * Pure reconciliation rule: if native `nativeDiagnoseNetwork` timed out or suffered an
     * unsplit-SNI reset (`tcpTlsFragmentReachable == false`), yet a true multi-record mid-SNI
     * fragmented TLS probe succeeded on a clean Cloudflare port, upgrade the diagnosis so
     * Auto-Pilot runs `MASQUE_H2_FRAGMENT` instead of falsely entering blackout mode (`Psiphon`).
     */
    /**
     * Whether [reconcileDiagnosisWithMidSniProbe] must run for `diag`: the native
     * diagnosis produced nothing, lost the fragmented-TLS probe, OR reported the
     * inconsistent `tcpFrag=true / cfEdge=false` combo. That third case used to skip
     * reconciliation entirely and drop Auto-Pilot into the blackout ladder — first
     * step for the default MASQUE_H3 profile is the 180s PSIPHON_ONLY emergency,
     * which no connect window can outlast — even though a clean mid-SNI probe to
     * the same edge would have upgraded the verdict. On a probe miss the diagnosis
     * is returned untouched: two failed probes IS the blackout.
     */
    internal fun needsMidSniReconciliation(diag: NetworkDiagnosisResult?): Boolean =
        diag == null || !diag.tcpTlsFragmentReachable || !diag.cloudflareEdgeReachable

    internal fun reconcileDiagnosisWithMidSniProbe(
        diag: NetworkDiagnosisResult?,
        midSniHit: Pair<String, Long>?,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkDiagnosisResult? {
        if (midSniHit == null) return diag
        val (peer, rttMs) = midSniHit
        if (diag == null) {
            return NetworkDiagnosisResult(
                udpQuicReachable = false,
                udpRttMs = 0L,
                bestUdpPeer = "",
                tcpTlsFragmentReachable = true,
                tcpRttMs = rttMs,
                bestTcpPeer = peer,
                cloudflareEdgeReachable = true,
                dnsPoisoned = false,
                recommendedStrategy = RecommendedStrategy.MASQUE_H2_FRAGMENT,
                elapsedMs = rttMs,
                diagnosedAtEpochMs = nowMs
            )
        }
        if (diag.tcpTlsFragmentReachable && diag.cloudflareEdgeReachable) {
            return diag
        }
        return diag.copy(
            tcpTlsFragmentReachable = true,
            tcpRttMs = rttMs,
            bestTcpPeer = peer,
            cloudflareEdgeReachable = true,
            recommendedStrategy = if (diag.udpQuicReachable) {
                RecommendedStrategy.MASQUE_H3
            } else {
                RecommendedStrategy.MASQUE_H2_FRAGMENT
            },
            diagnosedAtEpochMs = nowMs
        )
    }
}

