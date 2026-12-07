package com.arena.vpn.model

/**
 * Bilingual display titles for the Shroudly chain planner.
 *
 * Pure functions over [ShroudlyChainMode]/[ShroudlyDetourHelper]/[ShroudlyFallbackAction],
 * extracted from `ShroudlyChainPlanner` so that data/ (ArenaRepository) and
 * ui/ (ArenaViewModel) can render chain titles without importing the engine package.
 */
object ChainTitles {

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
}
