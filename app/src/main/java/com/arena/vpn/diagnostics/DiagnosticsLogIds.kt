package com.arena.vpn.diagnostics

/**
 * Central catalog of structured log event IDs for whole-project observability.
 *
 * Each ID is stable and maps 1:1 to docs/08 debugging guide.
 * Format: [SUBSYSTEM][LEVEL] id=EVENT_ID gen=... netHash=... ...
 * PRIVACY: no raw IPs, URLs, or PPPoE credentials — only hashes/sizes.
 */
object DiagnosticsLogIds {
    // Network / CPE
    const val SENSE_RESULT = "SENSE_RESULT"
    const val SENSE_CHANGE = "SENSE_CHANGE"
    const val CPE_GUARD_ON = "CPE_GUARD_ON"
    const val CPE_GUARD_CAPPED = "CPE_GUARD_CAPPED"
    /** `BUG-2026-253`: an engine start did not carry the CPE guard and the policy layer restored it. */
    const val CPE_GUARD_AUTO = "CPE_GUARD_AUTO"
    /** `BUG-2026-252`: the heavy-probe governor paced a dial instead of allowing a burst. */
    const val CPE_PACED_DIAL = "CPE_PACED_DIAL"
    /** `BUG-2026-254`: the TUN was torn down while a monitor loop had stopped watching it. */
    const val MONITOR_LOOP_LOST = "MONITOR_LOOP_LOST"
    const val MODEM_REBOOT_SUSPECTED = "MODEM_REBOOT_SUSPECTED"
    const val MODEM_FINGERPRINT_CHANGED = "MODEM_FINGERPRINT_CHANGED"
    const val GATEWAY_TIMEOUT = "GATEWAY_TIMEOUT"

    // H2 / MASQUE
    const val H2_KEEPALIVE_QUEUED = "H2_KEEPALIVE_QUEUED"
    const val H2_KEEPALIVE_TIMEOUT = "H2_KEEPALIVE_TIMEOUT"
    const val TURBO_GUARD = "TURBO_GUARD"
    const val TURBO_CANDIDATES_CAPPED = "TURBO_CANDIDATES_CAPPED"

    // VLESS
    const val VLESS_STAGGERED_RACE = "VLESS_STAGGERED_RACE"
    const val VLESS_STAGGERED_WIN = "VLESS_STAGGERED_WIN"
    const val VLESS_STAGGERED_TIMEOUT = "VLESS_STAGGERED_TIMEOUT"
    const val VLESS_WARM_DRAIN = "VLESS_WARM_DRAIN"
    const val VLESS_WARM_REPLENISH = "VLESS_WARM_REPLENISH"
    const val VLESS_SCANNER_WAVE2 = "VLESS_SCANNER_WAVE2"

    // Lifecycle / Standby
    const val SCREEN_OFF = "SCREEN_OFF"
    const val SCREEN_ON = "SCREEN_ON"
    const val SCREEN_ON_PROBE = "SCREEN_ON_PROBE"
    const val SCREEN_ON_PROBE_RESULT = "SCREEN_ON_PROBE_RESULT"
    const val STANDBY_ENTER = "STANDBY_ENTER"
    const val STANDBY_EXIT = "STANDBY_EXIT"

    // Geph5
    const val GEPH_POW_PROGRESS = "GEPH_POW_PROGRESS"
    const val GEPH_FRONTING_RACE = "GEPH_FRONTING_RACE"
    const val GEPH_TOKEN_MINT = "GEPH_TOKEN_MINT"

    // System / TUN
    const val TUN_CREATE = "TUN_CREATE"
    const val TUN_UPDATE_MTU = "TUN_UPDATE_MTU"
    const val TUN_CLOSE = "TUN_CLOSE"
    const val FDSAN_GUARD = "FDSAN_GUARD"

    // Health summary
    const val HEALTH_SUMMARY = "HEALTH_SUMMARY"

    // DPI fingerprint (FIX-30)
    const val DPI_FINGERPRINT = "DPI_FINGERPRINT"
    const val DPI_FINGERPRINT_MERGED = "DPI_FINGERPRINT_MERGED"
}
