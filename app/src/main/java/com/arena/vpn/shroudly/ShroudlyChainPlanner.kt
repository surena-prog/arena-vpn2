package com.arena.vpn.shroudly

import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.*
import com.arena.vpn.service.AutoPilotSupervisor
import com.arena.vpn.vless.VlessWsConfig

/**
 * Phase 2 (`SH-02`): Pure, deterministic planner for chaining Shroudly's C11 Anti-DPI
 * SOCKS5/UDP front-end (`127.0.0.1:<shroudlyPort>`) ahead of IP-changing overlay/tunnel engines:
 * - Cloudflare WARP / MASQUE (`MASQUE H2` TCP/TLS desync -> `Gool H2` -> `MASQUE H3` UDP Associate)
 * - Psiphon (`libpsiphon.so` via `--psiphon-only --upstream socks5://127.0.0.1:<port>`)
 * - Tor (`liblyrebird.so` + `arti` via `--tor-only --upstream socks5://127.0.0.1:<port>`)
 * - Any user-configured `ArenaProfile` (`useShroudlyFrontEnd = true` or `ACTIVE_AETHER_PROFILE`)
 */
object ShroudlyChainPlanner {

    data class ChainedSessionPlan(
        val profileId: String,
        val profileNameFa: String,
        val profileNameEn: String,
        val summaryBadge: String,
        val effectiveStrategy: ShroudlyStrategyPreset,
        val chainMode: ShroudlyChainMode,
        val chainTarget: ShroudlyChainTarget,
        val baseProfile: ArenaProfile,
        val isSyntheticChainProfile: Boolean,
        val steps: List<AutoPilotSupervisor.CascadeStep>
    ) {
        fun displayName(lang: AppLanguage): String =
            if (lang == AppLanguage.PERSIAN) profileNameFa else profileNameEn
    }

    fun upstreamUrl(shroudlyPort: Int): String {
        require(shroudlyPort in 1..65535) { "Invalid local Shroudly port: $shroudlyPort" }
        return "socks5://127.0.0.1:$shroudlyPort"
    }

    /** Settings-derived topology, not invented argv for a runtime-bound native process. */
    fun configurationPreview(settings: GlobalSettings, activeProfile: ArenaProfile): String {
        val mode = settings.shroudlyChainMode
        val chained = mode != ShroudlyChainMode.DIRECT &&
            mode != ShroudlyChainMode.HYBRID_SMART &&
            mode != ShroudlyChainMode.VLESS_WS
        // The planner needs a valid port, but it is intentionally never presented as a bound port.
        val plan = if (chained) buildForShroudlyMode(settings, activeProfile, shroudlyPort = 1) else null
        val domestic = plan?.baseProfile?.domesticIrDirect ?: settings.shroudlyBypassDomesticIr
        val custom = ShroudlyEngineSession.cleanCustomStrategySpec(settings.shroudlyCustomStrategySpec)
        val dns = ShroudlyCustomDnsSpec.parseConfigured(settings.shroudlyDnsMode, settings.shroudlyCustomDnsServer)
        val isFa = settings.language == AppLanguage.PERSIAN
        return buildList {
            add(if (isFa) "پیش‌نمایش تنظیمات؛ فرمان زنده یا قابل اجرا نیست" else "Configuration preview; not a live or executable command")
            add("topology: " + modeTitle(mode, settings.shroudlyChainPsiphonRegion, activeProfile.name,
                AppLanguage.ENGLISH, settings.shroudlyChainGephRegion, settings.shroudlyDetourHelper))
            add("strategy: ${custom ?: settings.shroudlyStrategy.spec} (native validates at startup)")
            add("domestic-direct: ${if (domestic) "on" else "off"}; owner: ${if (chained) "exit engine" else if (mode == ShroudlyChainMode.VLESS_WS) "VLESS" else "Shroudly"}")
            if (plan != null) add("planned exit candidates: " + plan.steps.joinToString(" -> ") { it.candidateProfile.protocol.name })
            val direct = ShroudlyEngineSession.cleanDirectDomains(settings.shroudlyDirectDomains)
            add("explicit direct domains: ${direct.joinToString(",").ifEmpty { "none" }} (independent exit rules)")
            if (mode == ShroudlyChainMode.HYBRID_SMART) {
                add("hybrid-detour-helper: ${detourHelperTitle(settings.shroudlyDetourHelper, AppLanguage.ENGLISH)} (default-sanctions=${settings.shroudlyUseDefaultSanctionedList}, blackhole-fallback=${settings.shroudlyDetourBlackhole})")
            }
            if (settings.shroudlyOnlyModeEnabled) {
                add("only-mode: on (${ShroudlyEngineSession.cleanRuleDomains(settings.shroudlyOnlyDomains).size} domain(s))")
            }
            if (mode == ShroudlyChainMode.DIRECT) {
                add(if (isFa) "حالت مستقیم آدرس IP را مخفی نمی‌کند و ترافیک plaintext را رمزگذاری نمی‌کند."
                    else "Direct mode does not hide your IP or encrypt plaintext traffic.")
            } else if (mode == ShroudlyChainMode.HYBRID_SMART) {
                add(if (isFa) "ترافیک مستقیم آدرس IP را برای دامنه‌های غیر-Detour مخفی نمی‌کند و ترافیک plaintext را رمزگذاری نمی‌کند."
                    else "Hybrid Smart mode does not hide your IP for non-detoured domains or encrypt plaintext traffic.")
            }
            add(if (dns.isFailure) "DNS: invalid custom configuration; startup will reject it"
                else "DNS: ${settings.shroudlyDnsMode.name}; effective strict: ${settings.shroudlyDnsStrict && dns.getOrNull() != null}")
            add(if (isFa) "پورت واقعی، احراز هویت، مسیر AdBlock و انتخاب نهایی با شبکه و fallback در زمان اجرا تعیین می‌شوند."
                else "Actual ports, authentication, AdBlock paths and final selection depend on runtime network state and fallback.")
        }.joinToString("\n")
    }

    /** Domains use the same bounded parser as native --direct and VLESS. Advanced
     * Aether route tokens remain untouched in profile.routeDirect, not parsed as domains. */
    private fun mergeDirectRules(vararg sources: String): String = sources
        .flatMap { it.split(',') }.map { it.trim() }.filter { it.isNotEmpty() }.distinct().joinToString(",")

    private fun exitProfile(profile: ArenaProfile, settings: GlobalSettings, inheritedRules: String = ""): ArenaProfile =
        profile.copy(
            domesticIrDirect = settings.shroudlyBypassDomesticIr,
            routeDirect = mergeDirectRules(profile.routeDirect, inheritedRules,
                ShroudlyEngineSession.cleanDirectDomains(settings.shroudlyDirectDomains).joinToString(","),
                if (settings.dataSaverEnabled) com.arena.vpn.model.IranDirectData.directBypassDomains.joinToString(",") else "")
        )

    internal fun carrierProfile(profile: ArenaProfile): ArenaProfile = profile.copy(
        domesticIrDirect = false, routeDirect = "", routeBlock = "", blockAdsAndTrackers = false
    )

    internal data class GephEdgePolicy(val domesticDirect: Boolean, val directDomains: Set<String>, val blockAds: Boolean)

    internal fun gephEdgePolicy(profile: ArenaProfile, settings: GlobalSettings, enableEdgeRouting: Boolean): GephEdgePolicy =
        if (!enableEdgeRouting) GephEdgePolicy(false, emptySet(), false)
        else GephEdgePolicy(profile.domesticIrDirect,
            (ShroudlyEngineSession.cleanDirectDomains(settings.shroudlyDirectDomains) +
                ShroudlyEngineSession.cleanDirectDomains(profile.routeDirect) +
                if (settings.dataSaverEnabled) com.arena.vpn.model.IranDirectData.directBypassDomains else emptySet()).toSet(), profile.blockAdsAndTrackers)

    fun reservedPortsFor(settings: GlobalSettings): Set<Int> = buildSet {
        add(settings.socksPort)
        if (settings.httpProxyEnabled) add(settings.httpProxyPort)
        add(settings.torBindPort)
        add(settings.psiphonBindPort)
        add(settings.gephBindPort)
    }

    fun detourHelperTitle(helper: ShroudlyDetourHelper, lang: AppLanguage): String {
        val isFa = lang == AppLanguage.PERSIAN
        return when (helper) {
            ShroudlyDetourHelper.WARP_AUTO -> if (isFa) "WARP+ خودکار" else "WARP+ Auto"
            ShroudlyDetourHelper.GEPH_AUTO -> if (isFa) "Geph5 نجات‌بخش" else "Geph5 Lifeline"
            ShroudlyDetourHelper.VLESS_ACTIVE -> if (isFa) "VLESS WS فعال" else "Active VLESS WS"
        }
    }

    fun modeTitle(
        mode: ShroudlyChainMode,
        psiphonRegion: String = "",
        activeProfileName: String = "",
        lang: AppLanguage,
        gephRegion: String = "",
        detourHelper: ShroudlyDetourHelper = ShroudlyDetourHelper.WARP_AUTO
    ): String {
        val isFa = lang == AppLanguage.PERSIAN
        val regionTag = psiphonRegion.trim().uppercase().let { if (it.isNotEmpty()) " ($it)" else "" }
        val gephTag = gephRegion.trim().uppercase().let { if (it.isNotEmpty()) " ($it)" else "" }
        return when (mode) {
            ShroudlyChainMode.DIRECT ->
                if (isFa) "مستقیم بدون سرور (پینگ بومی)" else "Direct Serverless (Native Ping)"
            ShroudlyChainMode.HYBRID_SMART -> {
                val h = detourHelperTitle(detourHelper, lang)
                if (isFa) "هیبرید هوشمند (مستقیم + Detour $h)" else "Hybrid Smart (Direct + $h Detour)"
            }
            ShroudlyChainMode.VLESS_WS ->
                if (isFa) "Shroudly + VLESS WS (آزمایشی بدون Xray)" else "Shroudly + VLESS WS (Zero-Xray Lab)"
            ShroudlyChainMode.WARP ->
                if (isFa) "Shroudly + تغییر IP با WARP" else "Shroudly + WARP Exit"
            ShroudlyChainMode.GEPH ->
                if (isFa) "Shroudly + نجات‌بخش Geph5$gephTag" else "Shroudly + Geph5 Lifeline$gephTag"
            ShroudlyChainMode.PSIPHON ->
                if (isFa) "Shroudly + سایفون$regionTag" else "Shroudly + Psiphon$regionTag"
            ShroudlyChainMode.TOR ->
                if (isFa) "Shroudly + شبکه Tor" else "Shroudly + Tor Exit"
            ShroudlyChainMode.ACTIVE_AETHER_PROFILE -> {
                val pName = activeProfileName.ifBlank { "Aether" }
                if (isFa) "Shroudly + پروفایل «$pName»" else "Shroudly + $pName"
            }
        }
    }

    fun fallbackActionLabel(action: ShroudlyFallbackAction, lang: AppLanguage): String {
        val isFa = lang == AppLanguage.PERSIAN
        return when (action) {
            ShroudlyFallbackAction.CHAIN_WARP ->
                if (isFa) "+ تغییر IP (WARP)" else "+ Chain WARP"
            ShroudlyFallbackAction.CHAIN_GEPH ->
                if (isFa) "+ نجات‌بخش (Geph5)" else "+ Chain Geph5"
            ShroudlyFallbackAction.CHAIN_PSIPHON ->
                if (isFa) "+ تغییر IP (سایفون)" else "+ Chain Psiphon"
            ShroudlyFallbackAction.CHAIN_TOR ->
                if (isFa) "+ تغییر IP (Tor)" else "+ Chain Tor"
            ShroudlyFallbackAction.SWITCH_TO_AETHER ->
                if (isFa) "سوییچ به Aether" else "Use Aether"
        }
    }

    fun buildForShroudlyMode(
        settings: GlobalSettings,
        activeProfile: ArenaProfile,
        shroudlyPort: Int,
        diagnosis: NetworkDiagnosisResult? = null,
        cachedSlot: CachedNetworkSlot? = null,
        avoidEndpoints: Set<String> = emptySet(),
        wifiModemGuard: Boolean = false,
        useSmartIpStack: Boolean = false,
        nowMs: Long = System.currentTimeMillis()
    ): ChainedSessionPlan {
        val socksUrl = upstreamUrl(shroudlyPort)
        val strat = settings.shroudlyStrategy
        val adBlock = settings.shroudlyAdBlockEnabled
        val ipStack = when {
            settings.shroudlyIpv4Only -> IpStackMode.IPV4
            useSmartIpStack -> IpStackMode.AUTO
            else -> IpStackMode.DUAL
        }

        val rawPlan = when (settings.shroudlyChainMode) {
            ShroudlyChainMode.DIRECT,
            ShroudlyChainMode.HYBRID_SMART -> error("${settings.shroudlyChainMode} uses startShroudlyDirectOrchestrator")
            ShroudlyChainMode.VLESS_WS -> error("VLESS_WS mode uses startShroudlyVlessWsOrchestrator")

            ShroudlyChainMode.WARP -> {
                val primaryH2 = ArenaProfile(
                    id = "shroudly-chain-warp",
                    name = "Shroudly → WARP",
                    protocol = AetherProtocol.MASQUE_H2,
                    scanMode = ScanMode.BALANCED,
                    ipStack = ipStack,
                    noizeProfile = NoizeProfile.AUTO,
                    quickReconnect = true,
                    domesticIrDirect = settings.shroudlyBypassDomesticIr,
                    blockAdsAndTrackers = adBlock,
                    upstreamProxy = socksUrl,
                    useShroudlyFrontEnd = true,
                    shroudlyProfileStrategy = strat
                )

                val steps = mutableListOf<AutoPilotSupervisor.CascadeStep>()

                // Step 0: Fast Per-ISP cached MASQUE endpoint over H2 TLS/TCP through Shroudly
                val fastCached = if (settings.perIspCacheEnabled) {
                    NetworkCacheStore.usableCachedEndpoints(
                        slot = cachedSlot,
                        udpAllowed = true,
                        avoidEndpoints = avoidEndpoints,
                        nowMs = nowMs
                    ).firstOrNull {
                        it.protocol == AetherProtocol.MASQUE_H2 &&
                            !ArenaEndpointUtils.isWireGuardOnlyEndpoint(it.endpoint)
                    }
                } else null

                if (fastCached != null) {
                    steps += AutoPilotSupervisor.CascadeStep(
                        id = "shroudly_warp_cached_h2",
                        titleFa = "اتصال سریع Shroudly → WARP H2 (${fastCached.endpoint})",
                        titleEn = "Fast Shroudly → WARP H2 (${fastCached.endpoint})",
                        candidateProfile = primaryH2.copy(
                            customPeer = fastCached.endpoint,
                            h2Peer = fastCached.endpoint
                        ),
                        connectBudgetMs = 8_500L,
                        cachedEndpointUsed = fastCached.endpoint
                    )
                }

                // Step 1: Adaptive MASQUE H2 over TCP/TLS so Shroudly C11 split/disorder desynchronizes SNI
                val stratBadge = ShroudlyNativePresets.badgeFor(
                    settings.shroudlyCustomStrategySpec,
                    strat.badge
                )
                steps += AutoPilotSupervisor.CascadeStep(
                    id = "shroudly_warp_h2",
                    titleFa = "عبور TLS از سپر Shroudly ($stratBadge) → تونل MASQUE H2",
                    titleEn = "Shroudly TLS Desync ($stratBadge) → MASQUE H2",
                    candidateProfile = primaryH2,
                    connectBudgetMs = 16_000L
                )

                // Step 2: Two-hop Gool over H2 (bypasses single-hop WARP peer/exit throttling while keeping TCP/TLS desync)
                steps += AutoPilotSupervisor.CascadeStep(
                    id = "shroudly_warp_gool_h2",
                    titleFa = "زنجیره دوپله‌ای Shroudly → Gool H2",
                    titleEn = "Two-Hop Shroudly → Gool H2",
                    candidateProfile = primaryH2.copy(
                        protocol = AetherProtocol.GOOL,
                        masqueUseH2ForMultiHop = true
                    ),
                    connectBudgetMs = 20_000L
                )

                // Step 3: MASQUE H3 over Shroudly's SOCKS5 UDP Associate relay if TCP:443 to edges is blocked
                steps += AutoPilotSupervisor.CascadeStep(
                    id = "shroudly_warp_h3_udp",
                    titleFa = "پشتیبان QUIC از رله UDP شرادلی → MASQUE H3",
                    titleEn = "Shroudly UDP Relay → MASQUE H3",
                    candidateProfile = primaryH2.copy(
                        protocol = AetherProtocol.MASQUE_H3,
                        quicV2Opener = true
                    ),
                    connectBudgetMs = 16_000L
                )

                ChainedSessionPlan(
                    profileId = primaryH2.id,
                    profileNameFa = "سپر Shroudly + تونل WARP",
                    profileNameEn = "Shroudly + WARP Tunnel",
                    summaryBadge = "Shroudly → WARP",
                    effectiveStrategy = strat,
                    chainMode = ShroudlyChainMode.WARP,
                    chainTarget = ShroudlyChainTarget.WarpRelay(
                        endpoint = fastCached?.endpoint ?: "auto-h2",
                        identityPath = "identities/aether-masque.toml"
                    ),
                    baseProfile = primaryH2,
                    isSyntheticChainProfile = true,
                    steps = steps
                )
            }

            ShroudlyChainMode.GEPH -> {
                val region = settings.shroudlyChainGephRegion.trim().uppercase()
                    .ifEmpty { activeProfile.gephRegion.trim().uppercase() }
                val regionBadge = if (region.isNotEmpty()) "($region)" else ""
                val gephProf = ArenaProfile(
                    id = "shroudly-chain-geph",
                    name = "Shroudly → Geph5$regionBadge",
                    protocol = AetherProtocol.GEPH_ONLY,
                    gephRegion = region,
                    gephPlusSecret = activeProfile.gephPlusSecret,
                    gephDirectExit = activeProfile.gephDirectExit,
                    gephForceTcpBridges = activeProfile.gephForceTcpBridges,
                    startupSecs = 35,
                    domesticIrDirect = settings.shroudlyBypassDomesticIr,
                    blockAdsAndTrackers = adBlock,
                    upstreamProxy = socksUrl,
                    useShroudlyFrontEnd = true,
                    shroudlyProfileStrategy = strat
                )
                val step = AutoPilotSupervisor.CascadeStep(
                    id = "shroudly_geph",
                    titleFa = "عبور ضد-DPI شرادلی → نجات‌بخش Geph5 $regionBadge".trim(),
                    titleEn = "Shroudly Anti-DPI → Geph5 Lifeline $regionBadge".trim(),
                    candidateProfile = gephProf,
                    connectBudgetMs = 38_000L
                )
                ChainedSessionPlan(
                    profileId = gephProf.id,
                    profileNameFa = if (region.isNotEmpty()) "سپر Shroudly + نجات‌بخش Geph5 ($region)" else "سپر Shroudly + نجات‌بخش Geph5",
                    profileNameEn = if (region.isNotEmpty()) "Shroudly + Geph5 ($region)" else "Shroudly + Geph5",
                    summaryBadge = if (region.isNotEmpty()) "Shroudly → Geph5($region)" else "Shroudly → Geph5",
                    effectiveStrategy = strat,
                    chainMode = ShroudlyChainMode.GEPH,
                    chainTarget = ShroudlyChainTarget.GephRelay(
                        localSocksPort = settings.socksPort,
                        region = region
                    ),
                    baseProfile = gephProf,
                    isSyntheticChainProfile = true,
                    steps = listOf(step)
                )
            }

            ShroudlyChainMode.PSIPHON -> {
                val region = settings.shroudlyChainPsiphonRegion.trim().uppercase()
                val regionBadge = if (region.isNotEmpty()) "($region)" else ""
                val psiphonProf = ArenaProfile(
                    id = "shroudly-chain-psiphon",
                    name = "Shroudly → Psiphon$regionBadge",
                    protocol = AetherProtocol.PSIPHON_ONLY,
                    psiphonFrontingMode = "auto",
                    psiphonRegion = region,
                    startupSecs = 40,
                    domesticIrDirect = settings.shroudlyBypassDomesticIr,
                    blockAdsAndTrackers = adBlock,
                    upstreamProxy = socksUrl,
                    useShroudlyFrontEnd = true,
                    shroudlyProfileStrategy = strat
                )
                val step = AutoPilotSupervisor.CascadeStep(
                    id = "shroudly_psiphon",
                    titleFa = "عبور ضد-DPI شرادلی → شبکه سایفون $regionBadge".trim(),
                    titleEn = "Shroudly Anti-DPI → Psiphon $regionBadge".trim(),
                    candidateProfile = psiphonProf,
                    connectBudgetMs = 42_000L
                )
                ChainedSessionPlan(
                    profileId = psiphonProf.id,
                    profileNameFa = if (region.isNotEmpty()) "سپر Shroudly + سایفون ($region)" else "سپر Shroudly + سایفون",
                    profileNameEn = if (region.isNotEmpty()) "Shroudly + Psiphon ($region)" else "Shroudly + Psiphon",
                    summaryBadge = if (region.isNotEmpty()) "Shroudly → Psiphon($region)" else "Shroudly → Psiphon",
                    effectiveStrategy = strat,
                    chainMode = ShroudlyChainMode.PSIPHON,
                    chainTarget = ShroudlyChainTarget.PsiphonRelay(localSocksPort = settings.socksPort),
                    baseProfile = psiphonProf,
                    isSyntheticChainProfile = true,
                    steps = listOf(step)
                )
            }

            ShroudlyChainMode.TOR -> {
                val bridgeMode = settings.shroudlyChainTorBridgeMode
                val torProf = ArenaProfile(
                    id = "shroudly-chain-tor",
                    name = "Shroudly → Tor",
                    protocol = AetherProtocol.TOR_ONLY,
                    torBridgeMode = bridgeMode,
                    startupSecs = 45,
                    domesticIrDirect = settings.shroudlyBypassDomesticIr,
                    blockAdsAndTrackers = adBlock,
                    upstreamProxy = socksUrl,
                    useShroudlyFrontEnd = true,
                    shroudlyProfileStrategy = strat
                )
                val step = AutoPilotSupervisor.CascadeStep(
                    id = "shroudly_tor",
                    titleFa = "عبور ضد-DPI و DoH شرادلی → شبکه Tor (${bridgeMode.name.lowercase()})",
                    titleEn = "Shroudly Anti-DPI & DoH → Tor (${bridgeMode.name.lowercase()})",
                    candidateProfile = torProf,
                    connectBudgetMs = 48_000L
                )
                ChainedSessionPlan(
                    profileId = torProf.id,
                    profileNameFa = "سپر Shroudly + شبکه Tor",
                    profileNameEn = "Shroudly + Tor Network",
                    summaryBadge = "Shroudly → Tor",
                    effectiveStrategy = strat,
                    chainMode = ShroudlyChainMode.TOR,
                    chainTarget = ShroudlyChainTarget.TorRelay(
                        localSocksPort = settings.socksPort,
                        bridgeSpec = bridgeMode.name.lowercase()
                    ),
                    baseProfile = torProf,
                    isSyntheticChainProfile = true,
                    steps = listOf(step)
                )
            }

            ShroudlyChainMode.ACTIVE_AETHER_PROFILE -> {
                buildForProfileFrontEnd(
                    baseProfile = activeProfile.copy(
                        domesticIrDirect = settings.shroudlyBypassDomesticIr,
                        useShroudlyFrontEnd = true,
                        shroudlyProfileStrategy = strat
                    ),
                    settings = settings,
                    shroudlyPort = shroudlyPort,
                    chainModeTag = ShroudlyChainMode.ACTIVE_AETHER_PROFILE,
                    diagnosis = diagnosis,
                    cachedSlot = cachedSlot,
                    avoidEndpoints = avoidEndpoints,
                    wifiModemGuard = wifiModemGuard
                )
            }
        }
        val routedPlan = rawPlan.copy(
            baseProfile = exitProfile(rawPlan.baseProfile, settings),
            steps = rawPlan.steps.map { it.copy(candidateProfile = exitProfile(it.candidateProfile, settings)) }
        )
        return if (wifiModemGuard) {
            routedPlan.copy(steps = AutoPilotSupervisor.adaptStepsForWifiModemGuard(routedPlan.steps, wifiModemGuard = true))
        } else routedPlan
    }

    fun buildForProfileFrontEnd(
        baseProfile: ArenaProfile,
        settings: GlobalSettings,
        shroudlyPort: Int,
        chainModeTag: ShroudlyChainMode = ShroudlyChainMode.ACTIVE_AETHER_PROFILE,
        diagnosis: NetworkDiagnosisResult? = null,
        cachedSlot: CachedNetworkSlot? = null,
        avoidEndpoints: Set<String> = emptySet(),
        wifiModemGuard: Boolean = false
    ): ChainedSessionPlan {
        val socksUrl = upstreamUrl(shroudlyPort)
        val strat = baseProfile.shroudlyProfileStrategy
        val rawSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = baseProfile,
            settings = settings,
            diagnosis = diagnosis,
            cachedSlot = cachedSlot,
            avoidEndpoints = avoidEndpoints,
            wifiModemGuard = wifiModemGuard
        )

        val wrappedSteps = mutableListOf<AutoPilotSupervisor.CascadeStep>()
        for (st in rawSteps) {
            val wrappedCandidate = st.candidateProfile.copy(
                // Rescue candidates must not silently turn domestic-direct back on.
                domesticIrDirect = baseProfile.domesticIrDirect,
                routeDirect = baseProfile.routeDirect,
                upstreamProxy = socksUrl,
                useShroudlyFrontEnd = true,
                shroudlyProfileStrategy = strat,
                blockAdsAndTrackers = st.candidateProfile.blockAdsAndTrackers || settings.shroudlyAdBlockEnabled
            )
            wrappedSteps += st.copy(
                titleFa = "Shroudly → ${st.titleFa}",
                titleEn = "Shroudly → ${st.titleEn}",
                candidateProfile = wrappedCandidate
            )
        }

        // Ensure an explicit TCP/TLS MASQUE H2 step exists when baseProfile is UDP (MASQUE_H3 or WIREGUARD)
        // without H2 fallback, because Shroudly's C11 TLS SNI desynchronizer operates on TCP streams.
        if (baseProfile.protocol in setOf(AetherProtocol.MASQUE_H3, AetherProtocol.WIREGUARD) &&
            !baseProfile.lockPeerNoRescan &&
            wrappedSteps.none { it.candidateProfile.protocol == AetherProtocol.MASQUE_H2 }
        ) {
            val h2Cand = baseProfile.copy(
                protocol = AetherProtocol.MASQUE_H2,
                customPeer = "",
                wgPeer = "",
                h2Peer = "",
                upstreamProxy = socksUrl,
                useShroudlyFrontEnd = true,
                shroudlyProfileStrategy = strat,
                blockAdsAndTrackers = baseProfile.blockAdsAndTrackers || settings.shroudlyAdBlockEnabled
            )
            val insertIdx = if (diagnosis != null && !diagnosis.udpQuicReachable) 0 else minOf(1, wrappedSteps.size)
            val stratBadge = ShroudlyNativePresets.badgeFor(
                settings.shroudlyCustomStrategySpec,
                strat.badge
            )
            wrappedSteps.add(
                insertIdx,
                AutoPilotSupervisor.CascadeStep(
                    id = "shroudly_profile_adaptive_h2",
                    titleFa = "Shroudly ($stratBadge) → MASQUE H2 (ضد-DPI روی TLS)",
                    titleEn = "Shroudly ($stratBadge) → MASQUE H2 (TLS Desync)",
                    candidateProfile = h2Cand,
                    connectBudgetMs = 16_000L
                )
            )
        }

        val target = when (baseProfile.protocol) {
            AetherProtocol.GEPH_ONLY -> ShroudlyChainTarget.GephRelay(settings.socksPort, baseProfile.gephRegion)
            AetherProtocol.PSIPHON_ONLY -> ShroudlyChainTarget.PsiphonRelay(settings.socksPort)
            AetherProtocol.TOR_ONLY -> ShroudlyChainTarget.TorRelay(settings.socksPort, baseProfile.torBridgeMode.name.lowercase())
            else -> ShroudlyChainTarget.WarpRelay(
                endpoint = baseProfile.effectiveGateway().ifBlank { "auto" },
                identityPath = "identities/aether.toml"
            )
        }

        val wrappedBase = baseProfile.copy(
            upstreamProxy = socksUrl,
            useShroudlyFrontEnd = true,
            shroudlyProfileStrategy = strat
        )

        return ChainedSessionPlan(
            profileId = baseProfile.id,
            profileNameFa = baseProfile.name,
            profileNameEn = baseProfile.name,
            summaryBadge = wrappedBase.summaryBadge(),
            effectiveStrategy = strat,
            chainMode = chainModeTag,
            chainTarget = target,
            baseProfile = wrappedBase,
            isSyntheticChainProfile = false,
            steps = AutoPilotSupervisor.adaptStepsForWifiModemGuard(wrappedSteps, wifiModemGuard = wifiModemGuard)
        )
    }

    /**
     * Detects whether a VLESS node is hosted on Cloudflare Workers / Pages or dialing into
     * Cloudflare's AS13335 Anycast edge without an external non-CF ProxyIP — where outbound
     * connections back to Cloudflare WARP (`162.159.198.2:443`) are rejected by Cloudflare's
     * Worker hairpin protection (`HTTP 400` / `Error 1003` / immediate stream close).
     */
    fun isCloudflareHairpinProneVless(
        vlessConfig: VlessWsConfig?,
        resolvedDialHost: String = ""
    ): Boolean {
        if (vlessConfig != null) {
            val hosts = listOf(vlessConfig.sni, vlessConfig.wsHost, vlessConfig.serverAddress)
                .map { it.trim().lowercase().substringBefore(':') }
            if (hosts.any { it.endsWith(".workers.dev") || it.endsWith(".pages.dev") }) {
                return true
            }
        }
        val dial = resolvedDialHost.trim().removePrefix("[").removeSuffix("]").lowercase()
        if (dial.isEmpty()) return false
        if (dial.startsWith("2606:4700:") || dial.startsWith("2a06:98c0:") || dial.startsWith("2803:f800:")) {
            return true
        }
        val parts = dial.split('.')
        if (parts.size == 4) {
            val o0 = parts[0].toIntOrNull() ?: return false
            val o1 = parts[1].toIntOrNull() ?: return false
            return (o0 == 104 && o1 in 16..31) ||
                (o0 == 172 && o1 in 64..71) ||
                (o0 == 162 && o1 in 158..159) ||
                (o0 == 188 && o1 == 114) ||
                (o0 == 198 && o1 == 41) ||
                (o0 == 141 && o1 == 101) ||
                (o0 == 108 && o1 == 162)
        }
        return false
    }

    /**
     * Builds the outer Aether exit plan for 3-hop `Shroudly C11 -> VLESS WS -> Aether`.
     * Forces TCP-compatible Aether transports (`MASQUE_H2` / `Gool H2` / `Psiphon`) because
     * the middle `VLESS + WebSocket` leg is a TCP stream, and includes an automatic Psiphon
     * fallback so even ProxyIP-less Cloudflare Worker VLESS configs can chain into Aether!
     */
    fun buildForVlessToAether(
        settings: GlobalSettings,
        activeProfile: ArenaProfile,
        vlessLocalSocksPort: Int,
        vlessRemark: String,
        wifiModemGuard: Boolean = false,
        cloudflareHostedVless: Boolean = false
    ): ChainedSessionPlan {
        val vlessSocksUrl = upstreamUrl(vlessLocalSocksPort)
        val strat = settings.shroudlyStrategy
        val ipStack = if (settings.shroudlyIpv4Only) IpStackMode.IPV4 else IpStackMode.DUAL
        val steps = mutableListOf<AutoPilotSupervisor.CascadeStep>()

        val withShroudly = settings.effectiveVlessConnectionMode().usesShroudly
        val prefix = if (withShroudly) "Shroudly → VLESS" else "VLESS"
        val hopCountFa = if (withShroudly) "زنجیره ۳ لایه" else "زنجیره ۲ لایه"
        val hopCountEn = if (withShroudly) "3-Hop" else "2-Hop"

        val baseH2 = ArenaProfile(
            id = if (withShroudly) "shroudly-vless-aether" else "vless-to-aether",
            name = "$prefix → Aether",
            protocol = AetherProtocol.MASQUE_H2,
            scanMode = ScanMode.BALANCED,
            ipStack = ipStack,
            customPeer = "162.159.198.2:443",
            lockPeerNoRescan = true,
            startupSecs = 9,
            noizeProfile = NoizeProfile.OFF,
            quickReconnect = true,
            domesticIrDirect = settings.shroudlyBypassDomesticIr,
            blockAdsAndTrackers = settings.shroudlyAdBlockEnabled,
            upstreamProxy = vlessSocksUrl,
            useShroudlyFrontEnd = withShroudly,
            shroudlyProfileStrategy = strat
        )

        val gephRegion = settings.shroudlyChainGephRegion.trim().uppercase()
            .ifEmpty { activeProfile.gephRegion.trim().uppercase() }
        val gephHopProfile = ArenaProfile(
            id = "shroudly-vless-geph",
            name = "$prefix → Geph5",
            protocol = AetherProtocol.GEPH_ONLY,
            gephRegion = gephRegion,
            gephPlusSecret = activeProfile.gephPlusSecret,
            gephDirectExit = activeProfile.gephDirectExit,
            gephForceTcpBridges = true,
            startupSecs = 35,
            domesticIrDirect = settings.shroudlyBypassDomesticIr,
            blockAdsAndTrackers = settings.shroudlyAdBlockEnabled,
            upstreamProxy = vlessSocksUrl,
            useShroudlyFrontEnd = withShroudly,
            shroudlyProfileStrategy = strat
        )

        when (settings.vlessLabAetherHop) {
            VlessAetherHop.GEPH_AUTO -> {
                steps += AutoPilotSupervisor.CascadeStep(
                    id = "vless_to_geph",
                    titleFa = "$hopCountFa: $prefix ($vlessRemark) → Geph5",
                    titleEn = "$hopCountEn: $prefix ($vlessRemark) → Geph5",
                    candidateProfile = gephHopProfile,
                    connectBudgetMs = 34_000L
                )
            }

            VlessAetherHop.ACTIVE_PROFILE -> {
                val coercedProto = when (activeProfile.protocol) {
                    AetherProtocol.MASQUE_H3, AetherProtocol.WIREGUARD -> AetherProtocol.MASQUE_H2
                    else -> activeProfile.protocol
                }
                if (!cloudflareHostedVless || coercedProto.usesStandaloneOverlay) {
                    val needsLockedExitPeer = !coercedProto.usesStandaloneOverlay && !activeProfile.hasAnySavedGateway()
                    val profCand = activeProfile.copy(
                        protocol = coercedProto,
                        customPeer = if (needsLockedExitPeer) "162.159.198.2:443" else activeProfile.customPeer,
                        lockPeerNoRescan = if (!coercedProto.usesStandaloneOverlay) true else activeProfile.lockPeerNoRescan,
                        startupSecs = if (needsLockedExitPeer) 9 else activeProfile.startupSecs,
                        masqueUseH2ForMultiHop = true,
                        upstreamProxy = vlessSocksUrl,
                        useShroudlyFrontEnd = withShroudly,
                        shroudlyProfileStrategy = strat
                    )
                    steps += AutoPilotSupervisor.CascadeStep(
                        id = "vless_to_active_profile",
                        titleFa = "$hopCountFa: $prefix → «${activeProfile.name}»",
                        titleEn = "$hopCountEn: $prefix → '${activeProfile.name}'",
                        candidateProfile = profCand,
                        connectBudgetMs = 12_000L
                    )
                }
            }

            VlessAetherHop.WARP_AUTO -> {
                if (!cloudflareHostedVless) {
                    steps += AutoPilotSupervisor.CascadeStep(
                        id = "vless_to_warp_h2",
                        titleFa = "$hopCountFa: $prefix ($vlessRemark) → WARP H2",
                        titleEn = "$hopCountEn: $prefix ($vlessRemark) → WARP H2",
                        candidateProfile = baseH2,
                        connectBudgetMs = 9_500L
                    )
                    steps += AutoPilotSupervisor.CascadeStep(
                        id = "vless_to_gool_h2",
                        titleFa = "$hopCountFa: $prefix → Gool H2",
                        titleEn = "$hopCountEn: $prefix → Gool H2",
                        candidateProfile = baseH2.copy(
                            protocol = AetherProtocol.GOOL,
                            customPeer = "162.159.199.87:443",
                            lockPeerNoRescan = true,
                            masqueUseH2ForMultiHop = true
                        ),
                        connectBudgetMs = 9_500L
                    )
                }
            }
        }

        // Automatic non-Cloudflare exit fallbacks (Geph5 -> Psiphon) for CF Worker VLESS nodes without ProxyIP
        if (steps.none { it.candidateProfile.protocol == AetherProtocol.GEPH_ONLY }) {
            steps += AutoPilotSupervisor.CascadeStep(
                id = "vless_to_geph_fallback",
                titleFa = "پشتیبان (مخصوص کلودفلر ورکر): $prefix → Geph5",
                titleEn = "CF-Worker Fallback: $prefix → Geph5",
                candidateProfile = gephHopProfile,
                connectBudgetMs = 28_000L
            )
        }

        // Automatic non-Cloudflare exit fallback (Psiphon) for CF Worker VLESS nodes without ProxyIP
        val psiphonFallback = ArenaProfile(
            id = "shroudly-vless-psiphon",
            name = "$prefix → Psiphon",
            protocol = AetherProtocol.PSIPHON_ONLY,
            psiphonFrontingMode = "auto",
            psiphonRegion = settings.shroudlyChainPsiphonRegion,
            startupSecs = 35,
            domesticIrDirect = settings.shroudlyBypassDomesticIr,
            blockAdsAndTrackers = settings.shroudlyAdBlockEnabled,
            upstreamProxy = vlessSocksUrl,
            useShroudlyFrontEnd = withShroudly,
            shroudlyProfileStrategy = strat
        )
        if (steps.none { it.candidateProfile.protocol == AetherProtocol.PSIPHON_ONLY }) {
            steps += AutoPilotSupervisor.CascadeStep(
                id = "vless_to_psiphon_fallback",
                titleFa = "پشتیبان (مخصوص کلودفلر ورکر): $prefix → سایفون",
                titleEn = "CF-Worker Fallback: $prefix → Psiphon",
                candidateProfile = psiphonFallback,
                connectBudgetMs = 24_000L
            )
        }

        val inheritedRules = if (settings.vlessLabAetherHop == VlessAetherHop.ACTIVE_PROFILE) activeProfile.routeDirect else ""
        val adaptedVlessAetherSteps = AutoPilotSupervisor.adaptStepsForWifiModemGuard(
            steps = steps.map { it.copy(candidateProfile = exitProfile(it.candidateProfile, settings, inheritedRules)) },
            wifiModemGuard = wifiModemGuard
        )
        return ChainedSessionPlan(
            profileId = if (withShroudly) "shroudly-vless-aether" else "vless-to-aether",
            profileNameFa = "$prefix ($vlessRemark) → Aether",
            profileNameEn = "$prefix ($vlessRemark) → Aether",
            summaryBadge = "$prefix → Aether",
            effectiveStrategy = strat,
            chainMode = ShroudlyChainMode.VLESS_WS,
            chainTarget = ShroudlyChainTarget.WarpRelay("vless-bridge", "identities/aether-masque.toml"),
            baseProfile = adaptedVlessAetherSteps.first().candidateProfile,
            isSyntheticChainProfile = true,
            steps = adaptedVlessAetherSteps
        )
    }

    /**
     * Builds the middle Aether bridge cascade for 3-hop `Shroudly C11 -> Aether -> VLESS WS`
     * (and for automatic `Shroudly -> Aether` healing when a VLESS config's SNI/address is dirty).
     */
    fun buildAetherBridgeStepsForVless(
        settings: GlobalSettings,
        activeProfile: ArenaProfile,
        shroudlyFrontPort: Int,
        cachedSlot: CachedNetworkSlot? = null,
        avoidEndpoints: Set<String> = emptySet(),
        wifiModemGuard: Boolean = false,
        preferTcpMasqueFirst: Boolean = false,
        excludeUdpCarriers: Boolean = false,
        useSmartIpStack: Boolean = false,
        sensedAetherIpStack: IpStackMode = IpStackMode.AUTO,
        excludeWarpCarriers: Boolean = false,
        // Injectable like `AutoPilotSupervisor.buildCascadeSteps(nowMs = ...)`. The trap
        // window is a wall-clock comparison, so a caller that cannot move the clock
        // cannot test the decision at all -- and, worse, a test that passes a synthetic
        // `v4TrapUntilEpochMs` silently reads as "no trap armed".
        nowMs: Long = System.currentTimeMillis()
    ): List<AutoPilotSupervisor.CascadeStep> {
        val rawSteps = buildAetherBridgeStepsForVlessInternal(
            settings = settings,
            activeProfile = activeProfile,
            shroudlyFrontPort = shroudlyFrontPort,
            cachedSlot = cachedSlot,
            avoidEndpoints = avoidEndpoints,
            preferTcpMasqueFirst = preferTcpMasqueFirst,
            excludeUdpCarriers = excludeUdpCarriers,
            useSmartIpStack = useSmartIpStack,
            sensedAetherIpStack = sensedAetherIpStack,
            excludeWarpCarriers = excludeWarpCarriers,
            nowMs = nowMs
        )
        return AutoPilotSupervisor.adaptStepsForWifiModemGuard(
            rawSteps.map { it.copy(candidateProfile = carrierProfile(it.candidateProfile)) }, wifiModemGuard = wifiModemGuard)
    }

    private fun buildAetherBridgeStepsForVlessInternal(
        settings: GlobalSettings,
        activeProfile: ArenaProfile,
        shroudlyFrontPort: Int,
        cachedSlot: CachedNetworkSlot? = null,
        avoidEndpoints: Set<String> = emptySet(),
        preferTcpMasqueFirst: Boolean = false,
        excludeUdpCarriers: Boolean = false,
        useSmartIpStack: Boolean = false,
        sensedAetherIpStack: IpStackMode = IpStackMode.AUTO,
        excludeWarpCarriers: Boolean = false,
        nowMs: Long = System.currentTimeMillis()
    ): List<AutoPilotSupervisor.CascadeStep> {
        val socksUrl = if (shroudlyFrontPort > 0) upstreamUrl(shroudlyFrontPort) else ""
        val strat = settings.shroudlyStrategy
        // Fix-27 (Log-13): the VLESS→Aether bridge leg must honour the IPv4-trap
        // learning too, exactly like the standalone carrier path in
        // AutoPilotSupervisor.buildCascadeSteps.
        //
        // `NetworkCacheStore` records per network that IPv4 completes a TLS handshake
        // and then carries no body, and holds it for three hours. Before this, the
        // bridge leg chose its stack from settings alone — so on a network where real
        // VLESS traffic had already proved IPv4 dead, the Aether carrier behind it
        // still dialled `--dual` or `-4` and hit the same trap one layer down. That is
        // why "automatic" could look fixed at the surface and still fail end to end.
        //
        // As on the other path, only an *automatic* decision is moved. Two things are
        // explicit user intent and must win over anything learned:
        //   - `shroudlyIpv4Only`, the app's own IPv4-only pin;
        //   - `globalIpFamilyPolicy == IPV4_STRICT`, which is what makes the sense layer
        //     report `IpStackMode.IPV4` in the first place.
        // Anything else the sense layer says is a measurement, and a measurement is
        // exactly what the trap window is allowed to overrule — that is its whole point.
        val ipv4Pinned = settings.shroudlyIpv4Only ||
            settings.globalIpFamilyPolicy == GlobalIpFamilyPolicy.IPV4_STRICT
        val learnedV4Trap = !ipv4Pinned &&
            NetworkCacheStore.isV4TrapForSlot(cachedSlot, nowMs)
        val ipStack = when {
            settings.shroudlyIpv4Only -> IpStackMode.IPV4
            // `IPV4_STRICT` is an explicit user decision and should not depend on
            // whether auto-sense happens to be enabled for this call: without this
            // branch it only took effect through the sense layer, so a caller that
            // passed `useSmartIpStack = false` silently got `DUAL`.
            settings.globalIpFamilyPolicy == GlobalIpFamilyPolicy.IPV4_STRICT -> IpStackMode.IPV4
            learnedV4Trap && sensedAetherIpStack != IpStackMode.IPV6 -> IpStackMode.IPV6
            useSmartIpStack && sensedAetherIpStack != IpStackMode.AUTO -> sensedAetherIpStack
            useSmartIpStack -> IpStackMode.AUTO
            else -> IpStackMode.DUAL
        }

        val gephBridgeRegion = settings.shroudlyChainGephRegion.trim().uppercase()
            .ifEmpty { activeProfile.gephRegion.trim().uppercase() }

        // Direct Native Aether -> VLESS (`shroudlyFrontPort <= 0`): full native UDP/WG/QUIC/H2/Gool/Geph5 power!
        if (shroudlyFrontPort <= 0) {
            val directSteps = mutableListOf<AutoPilotSupervisor.CascadeStep>()

            if (settings.vlessLabAetherHop == VlessAetherHop.GEPH_AUTO || excludeWarpCarriers) {
                directSteps += AutoPilotSupervisor.CascadeStep(
                    id = "direct_aether_geph_selected",
                    titleFa = "راه‌اندازی حامل نجات‌بخش Geph5...",
                    titleEn = "Starting Geph5 Lifeline carrier...",
                    candidateProfile = ArenaProfile(
                        id = "direct-geph-bridge-vless",
                        name = "Geph5 Direct Bridge",
                        protocol = AetherProtocol.GEPH_ONLY,
                        gephRegion = gephBridgeRegion,
                        gephPlusSecret = activeProfile.gephPlusSecret,
                        gephDirectExit = activeProfile.gephDirectExit,
                        gephForceTcpBridges = activeProfile.gephForceTcpBridges,
                        startupSecs = 35,
                        domesticIrDirect = false,
                        routeDirect = "",
                        blockAdsAndTrackers = settings.shroudlyAdBlockEnabled
                    ),
                    connectBudgetMs = 36_000L
                )
                if (excludeWarpCarriers && settings.vlessLabAetherHop != VlessAetherHop.GEPH_AUTO) {
                    directSteps += AutoPilotSupervisor.CascadeStep(
                        id = "direct_aether_psiphon_nonwarp",
                        titleFa = "پشتیبان حامل غیرکلودفلر (Psiphon)...",
                        titleEn = "Fallback non-Cloudflare carrier (Psiphon)...",
                        candidateProfile = ArenaProfile(
                            id = "direct-psiphon-bridge-vless",
                            name = "Psiphon Direct Bridge",
                            protocol = AetherProtocol.PSIPHON_ONLY,
                            psiphonFrontingMode = "auto",
                            psiphonRegion = settings.shroudlyChainPsiphonRegion,
                            startupSecs = 40,
                            domesticIrDirect = false,
                            routeDirect = "",
                            blockAdsAndTrackers = settings.shroudlyAdBlockEnabled
                        ),
                        connectBudgetMs = 40_000L
                    )
                }
                return directSteps
            }

            if (settings.vlessLabAetherHop == VlessAetherHop.ACTIVE_PROFILE) {
                // This path builds its stack from the active profile rather than from the
                // `ipStack` computed above, so it needs the trap question asked again --
                // otherwise choosing "active profile" as the Aether carrier would be the
                // one way to keep dialling a family the learner had already ruled out.
                val activeIpStack = when {
                    // `shroudlyIpv4Only` is the app's own IPv4-only pin and outranks
                    // everything below it, exactly as it does on the default path. It
                    // was not consulted here at all, so choosing "active profile" as the
                    // carrier silently ignored it.
                    settings.shroudlyIpv4Only -> IpStackMode.IPV4
                    learnedV4Trap && activeProfile.ipStack != IpStackMode.IPV6 -> IpStackMode.IPV6
                    useSmartIpStack && sensedAetherIpStack != IpStackMode.AUTO -> sensedAetherIpStack
                    useSmartIpStack && activeProfile.ipStack == IpStackMode.IPV4 -> IpStackMode.AUTO
                    else -> activeProfile.ipStack
                }
                val baseActive = if (
                    excludeUdpCarriers &&
                    activeProfile.protocol in setOf(AetherProtocol.WIREGUARD, AetherProtocol.MASQUE_H3)
                ) {
                    activeProfile.copy(
                        protocol = AetherProtocol.MASQUE_H2,
                        fragmentEnabled = true,
                        customPeer = "",
                        wgPeer = "",
                        h2Peer = "",
                        ipStack = activeIpStack,
                        upstreamProxy = "",
                        useShroudlyFrontEnd = false,
                        domesticIrDirect = false,
                        routeDirect = ""
                    )
                } else {
                    activeProfile.copy(
                        ipStack = activeIpStack,
                        upstreamProxy = "",
                        useShroudlyFrontEnd = false,
                        domesticIrDirect = false,
                        routeDirect = ""
                    )
                }
                directSteps += AutoPilotSupervisor.CascadeStep(
                    id = "direct_aether_active",
                    titleFa = "راه‌اندازی مستقیم تانل Aether («${activeProfile.name}»)...",
                    titleEn = "Starting direct Aether tunnel ('${activeProfile.name}')...",
                    candidateProfile = baseActive,
                    connectBudgetMs = 22_000L
                )
            }

            val baseNativeWg = ArenaProfile(
                id = "direct-aether-bridge-vless",
                name = "Aether Direct Bridge",
                protocol = AetherProtocol.WIREGUARD,
                scanMode = ScanMode.BALANCED,
                ipStack = ipStack,
                noizeProfile = NoizeProfile.AUTO,
                fragmentEnabled = true,
                quickReconnect = true,
                domesticIrDirect = false,
                routeDirect = "",
                blockAdsAndTrackers = settings.shroudlyAdBlockEnabled,
                upstreamProxy = "",
                useShroudlyFrontEnd = false
            )

            val cachedEntry = if (settings.perIspCacheEnabled) {
                NetworkCacheStore.usableCachedEndpoints(
                    slot = cachedSlot,
                    udpAllowed = !excludeUdpCarriers,
                    avoidEndpoints = avoidEndpoints,
                    nowMs = nowMs
                ).firstOrNull { entry ->
                    entry.protocol in setOf(
                        AetherProtocol.MASQUE_H2,
                        AetherProtocol.MASQUE_H3,
                        AetherProtocol.WIREGUARD,
                        AetherProtocol.GOOL
                    ) && (!excludeUdpCarriers || entry.protocol !in setOf(AetherProtocol.WIREGUARD, AetherProtocol.MASQUE_H3))
                }
            } else null

            if (cachedEntry != null) {
                val cachedProtocol = cachedEntry.protocol
                val cachedProfile = when (cachedProtocol) {
                    AetherProtocol.MASQUE_H2 -> baseNativeWg.copy(
                        protocol = AetherProtocol.MASQUE_H2,
                        customPeer = cachedEntry.endpoint,
                        fragmentEnabled = true
                    )
                    AetherProtocol.MASQUE_H3 -> baseNativeWg.copy(
                        protocol = AetherProtocol.MASQUE_H3,
                        customPeer = cachedEntry.endpoint,
                        quicV2Opener = true
                    )
                    AetherProtocol.GOOL -> baseNativeWg.copy(
                        protocol = AetherProtocol.GOOL,
                        customPeer = cachedEntry.endpoint,
                        masqueUseH2ForMultiHop = preferTcpMasqueFirst || excludeUdpCarriers,
                        fragmentEnabled = true
                    )
                    else -> baseNativeWg.copy(
                        protocol = AetherProtocol.WIREGUARD,
                        customPeer = cachedEntry.endpoint
                    )
                }
                directSteps += AutoPilotSupervisor.CascadeStep(
                    id = "direct_aether_cached",
                    titleFa = "اتصال سریع تانل مستقیم Aether (${cachedProtocol.badge} • ${cachedEntry.endpoint})...",
                    titleEn = "Fast direct Aether tunnel (${cachedProtocol.badge} • ${cachedEntry.endpoint})...",
                    candidateProfile = cachedProfile,
                    connectBudgetMs = 8_500L,
                    cachedEndpointUsed = cachedEntry.endpoint
                )
            }

            val wgStep = AutoPilotSupervisor.CascadeStep(
                id = "direct_aether_wg_noize",
                titleFa = "راه‌اندازی تانل مستقیم Aether (WireGuard + Noize)...",
                titleEn = "Starting direct Aether (WireGuard + Noize)...",
                candidateProfile = baseNativeWg,
                connectBudgetMs = 16_000L
            )

            val h3Step = AutoPilotSupervisor.CascadeStep(
                id = "direct_aether_masque_h3",
                titleFa = "راه‌اندازی تانل مستقیم Aether (MASQUE H3 / QUIC)...",
                titleEn = "Starting direct Aether (MASQUE H3 / QUIC)...",
                candidateProfile = baseNativeWg.copy(
                    protocol = AetherProtocol.MASQUE_H3,
                    quicV2Opener = true
                ),
                connectBudgetMs = 16_000L
            )

            val h2Step = AutoPilotSupervisor.CascadeStep(
                id = "direct_aether_masque_h2",
                titleFa = "راه‌اندازی تانل مستقیم Aether (MASQUE H2 + Fragment)...",
                titleEn = "Starting direct Aether (MASQUE H2 + Fragment)...",
                candidateProfile = baseNativeWg.copy(
                    protocol = AetherProtocol.MASQUE_H2,
                    fragmentEnabled = true
                ),
                connectBudgetMs = 17_000L
            )

            when {
                excludeUdpCarriers -> {
                    directSteps += h2Step
                }
                preferTcpMasqueFirst -> {
                    directSteps += h2Step
                    directSteps += h3Step
                    directSteps += wgStep
                }
                else -> {
                    directSteps += wgStep
                    directSteps += h3Step
                    directSteps += h2Step
                }
            }

            directSteps += AutoPilotSupervisor.CascadeStep(
                id = "direct_aether_gool",
                titleFa = "راه‌اندازی تانل مستقیم دوپله‌ای Aether (Gool)...",
                titleEn = "Starting direct 2-hop Aether (Gool)...",
                candidateProfile = baseNativeWg.copy(
                    protocol = AetherProtocol.GOOL,
                    masqueUseH2ForMultiHop = preferTcpMasqueFirst || excludeUdpCarriers,
                    fragmentEnabled = true
                ),
                connectBudgetMs = 20_000L
            )

            directSteps += AutoPilotSupervisor.CascadeStep(
                id = "direct_aether_geph",
                titleFa = "پشتیبان حامل نجات‌بخش (Geph5)...",
                titleEn = "Fallback Geph5 Lifeline carrier...",
                candidateProfile = baseNativeWg.copy(
                    protocol = AetherProtocol.GEPH_ONLY,
                    gephRegion = gephBridgeRegion,
                    gephPlusSecret = activeProfile.gephPlusSecret,
                    gephDirectExit = activeProfile.gephDirectExit,
                    gephForceTcpBridges = activeProfile.gephForceTcpBridges,
                    startupSecs = 35
                ),
                connectBudgetMs = 36_000L
            )

            directSteps += AutoPilotSupervisor.CascadeStep(
                id = "direct_aether_psiphon",
                titleFa = "پشتیبان تانل مستقیم Aether (Psiphon)...",
                titleEn = "Fallback direct Aether (Psiphon)...",
                candidateProfile = baseNativeWg.copy(
                    protocol = AetherProtocol.PSIPHON_ONLY,
                    psiphonFrontingMode = "auto",
                    psiphonRegion = settings.shroudlyChainPsiphonRegion,
                    startupSecs = 40
                ),
                connectBudgetMs = 40_000L
            )

            return directSteps
        }

        if (settings.vlessLabAetherHop == VlessAetherHop.GEPH_AUTO || excludeWarpCarriers) {
            val gephSelected = ArenaProfile(
                id = "shroudly-geph-bridge-vless",
                name = "Shroudly ⇄ Geph5",
                protocol = AetherProtocol.GEPH_ONLY,
                gephRegion = gephBridgeRegion,
                gephPlusSecret = activeProfile.gephPlusSecret,
                gephDirectExit = activeProfile.gephDirectExit,
                gephForceTcpBridges = true,
                startupSecs = 35,
                domesticIrDirect = false,
                routeDirect = "",
                blockAdsAndTrackers = settings.shroudlyAdBlockEnabled,
                upstreamProxy = socksUrl,
                useShroudlyFrontEnd = shroudlyFrontPort > 0,
                shroudlyProfileStrategy = strat
            )
            val nonWarpSteps = mutableListOf(
                AutoPilotSupervisor.CascadeStep(
                    id = "aether_bridge_geph_selected",
                    titleFa = "راه‌اندازی حامل درهم Shroudly → Geph5...",
                    titleEn = "Starting Shroudly → Geph5 carrier...",
                    candidateProfile = gephSelected,
                    connectBudgetMs = 36_000L
                )
            )
            if (excludeWarpCarriers && settings.vlessLabAetherHop != VlessAetherHop.GEPH_AUTO) {
                nonWarpSteps += AutoPilotSupervisor.CascadeStep(
                    id = "aether_bridge_psiphon_nonwarp",
                    titleFa = "پشتیبان حامل غیرکلودفلر Shroudly → Psiphon...",
                    titleEn = "Fallback Shroudly → Psiphon carrier...",
                    candidateProfile = ArenaProfile(
                        id = "shroudly-psiphon-bridge-vless",
                        name = "Shroudly ⇄ Psiphon",
                        protocol = AetherProtocol.PSIPHON_ONLY,
                        psiphonFrontingMode = "auto",
                        psiphonRegion = settings.shroudlyChainPsiphonRegion,
                        startupSecs = 40,
                        domesticIrDirect = false,
                        routeDirect = "",
                        blockAdsAndTrackers = settings.shroudlyAdBlockEnabled,
                        upstreamProxy = socksUrl,
                        useShroudlyFrontEnd = shroudlyFrontPort > 0,
                        shroudlyProfileStrategy = strat
                    ),
                    connectBudgetMs = 40_000L
                )
            }
            return nonWarpSteps
        }

        if (settings.vlessLabAetherHop == VlessAetherHop.ACTIVE_PROFILE) {
            val base = activeProfile.copy(
                upstreamProxy = socksUrl,
                useShroudlyFrontEnd = true,
                shroudlyProfileStrategy = strat,
                domesticIrDirect = false,
                routeDirect = ""
            )
            return listOf(
                AutoPilotSupervisor.CascadeStep(
                    id = "aether_bridge_active",
                    titleFa = "راه‌اندازی تانل درهم Shroudly → «${activeProfile.name}»...",
                    titleEn = "Starting Shroudly → '${activeProfile.name}' tunnel...",
                    candidateProfile = base,
                    connectBudgetMs = 24_000L
                )
            )
        }

        val steps = mutableListOf<AutoPilotSupervisor.CascadeStep>()
        val baseH2 = ArenaProfile(
            id = "aether-bridge-for-vless",
            name = "Shroudly ⇄ Aether",
            protocol = AetherProtocol.MASQUE_H2,
            scanMode = ScanMode.BALANCED,
            ipStack = ipStack,
            noizeProfile = NoizeProfile.AUTO,
            quickReconnect = true,
            domesticIrDirect = false,
            routeDirect = "",
            blockAdsAndTrackers = settings.shroudlyAdBlockEnabled,
            upstreamProxy = socksUrl,
            useShroudlyFrontEnd = shroudlyFrontPort > 0,
            shroudlyProfileStrategy = strat
        )

        val fastEp = if (settings.perIspCacheEnabled) {
            NetworkCacheStore.usableCachedEndpoints(
                slot = cachedSlot,
                udpAllowed = !excludeUdpCarriers,
                avoidEndpoints = avoidEndpoints,
                nowMs = nowMs
            ).firstOrNull {
                it.protocol == AetherProtocol.MASQUE_H2 &&
                    !ArenaEndpointUtils.isWireGuardOnlyEndpoint(it.endpoint)
            }?.endpoint
        } else null

        if (!fastEp.isNullOrBlank()) {
            steps += AutoPilotSupervisor.CascadeStep(
                id = "aether_bridge_cached_h2",
                titleFa = "اتصال سریع Shroudly → Aether H2 ($fastEp)...",
                titleEn = "Fast Shroudly → Aether H2 ($fastEp)...",
                candidateProfile = baseH2.copy(customPeer = fastEp, h2Peer = fastEp),
                connectBudgetMs = 9_500L,
                cachedEndpointUsed = fastEp
            )
        }

        steps += AutoPilotSupervisor.CascadeStep(
            id = "aether_bridge_warp_h2",
            titleFa = "راه‌اندازی تانل Shroudly → Aether MASQUE H2...",
            titleEn = "Connecting Shroudly → Aether MASQUE H2...",
            candidateProfile = baseH2,
            connectBudgetMs = 18_000L
        )

        steps += AutoPilotSupervisor.CascadeStep(
            id = "aether_bridge_gool_h2",
            titleFa = "راه‌اندازی تانل درهم دوپله‌ای Shroudly → Aether Gool H2...",
            titleEn = "Connecting 2-Hop Entangled Shroudly → Aether Gool H2...",
            candidateProfile = baseH2.copy(
                protocol = AetherProtocol.GOOL,
                masqueUseH2ForMultiHop = true
            ),
            connectBudgetMs = 22_000L
        )

        if (shroudlyFrontPort > 0) {
            steps += AutoPilotSupervisor.CascadeStep(
                id = "aether_bridge_h3_udp",
                titleFa = "عبور QUIC از رله UDP شرادلی → Aether MASQUE H3...",
                titleEn = "Connecting Shroudly UDP → Aether MASQUE H3...",
                candidateProfile = baseH2.copy(
                    protocol = AetherProtocol.MASQUE_H3,
                    quicV2Opener = true
                ),
                connectBudgetMs = 18_000L
            )
        }

        steps += AutoPilotSupervisor.CascadeStep(
            id = "aether_bridge_geph",
            titleFa = "پشتیبان ضد-تحریم Shroudly → نجات‌بخش Geph5...",
            titleEn = "Fallback Shroudly → Geph5 Lifeline...",
            candidateProfile = baseH2.copy(
                protocol = AetherProtocol.GEPH_ONLY,
                gephRegion = gephBridgeRegion,
                gephPlusSecret = activeProfile.gephPlusSecret,
                gephDirectExit = activeProfile.gephDirectExit,
                gephForceTcpBridges = true,
                startupSecs = 35
            ),
            connectBudgetMs = 36_000L
        )

        steps += AutoPilotSupervisor.CascadeStep(
            id = "aether_bridge_psiphon",
            titleFa = "پشتیبان ضد-تحریم Shroudly → Aether سایفون...",
            titleEn = "Fallback Shroudly → Aether Psiphon...",
            candidateProfile = baseH2.copy(
                protocol = AetherProtocol.PSIPHON_ONLY,
                psiphonFrontingMode = "auto",
                psiphonRegion = settings.shroudlyChainPsiphonRegion,
                startupSecs = 40
            ),
            connectBudgetMs = 42_000L
        )
        return steps
    }
}
