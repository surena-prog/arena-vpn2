package com.arena.vpn.diagnostics

import com.arena.vpn.model.CoreEngineMode
import com.arena.vpn.model.CoreLogItem
import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.model.NetworkSenseSnapshot
import com.arena.vpn.model.SavedVlessProfile
import com.arena.vpn.model.SenseIpVerdict
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ArenaDiagnosticsTest {

    @Test
    fun `support report exposes UDP evidence without claiming enablement is traffic`() {
        val logs = listOf(
            log(1, "[VLESS-UDP] event=v2-config enabled=true idleMs=60000"),
            log(2, "[VLESS-UDP] event=v2-stream-open association=1 targetKind=domain active=1 opened=1"),
            log(3, "[VLESS-UDP] event=v2-first-response responses=1 active=1"),
            log(4, "[VLESS-UDP] event=v2-idle-expiry expiries=1 recovery=next-datagram"),
            log(5, "[VLESS-UDP] event=v2-network-reset resets=1 closedStreams=0 recovery=next-datagram")
        )

        val report = ArenaDiagnostics.buildReport(
            metadata = linkedMapOf(
                "app_version" to "test-build",
                "udp_v2_setting" to "enabled"
            ),
            logs = logs,
            generatedAt = Instant.parse("2026-11-07T12:00:00Z")
        )

        assertTrue(report.contains("Arena Diagnostics Report v1"))
        assertTrue(report.contains("generated_at=2026-11-07T12:00:00Z"))
        assertTrue(report.contains("stream_open_events=1"))
        assertTrue(report.contains("first_response_events=1"))
        assertTrue(report.contains("response_or_health_summaries=1"))
        assertTrue(report.contains("idle_expiry_events=1"))
        assertTrue(report.contains("network_reset_events=1"))
        assertTrue(report.contains("enabled without stream-open/response does not prove UDP v2 traffic"))
    }

    @Test
    fun `redaction removes configuration credentials addresses hosts and long tokens`() {
        val secrets = listOf(
            "vless://123e4567-e89b-42d3-a456-426614174000@edge.example.com:443?security=tls#profile",
            "jvless://123e4567-e89b-42d3-a456-426614174000@worker.secret.ir:8443?security=tls#mci",
            "identity=123e4567-e89b-42d3-a456-426614174000",
            "password=super-secret",
            "server=192.0.2.10:443",
            "peer=2001:db8:1234:5678:90ab:cdef:1111:2222",
            "local=[::1]:1080",
            "host=private.example.org",
            "email=person@example.net",
            "token=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789==",
            "url=https://example.com/private?token=secret"
        )

        val sanitized = ArenaDiagnostics.sanitize(secrets.joinToString(" | "))

        assertFalse(sanitized.contains("123e4567-e89b-42d3-a456-426614174000"))
        assertFalse(sanitized.contains("worker.secret.ir"))
        assertFalse(sanitized.contains("super-secret"))
        assertFalse(sanitized.contains("192.0.2.10"))
        assertFalse(sanitized.contains("2001:db8"))
        assertFalse(sanitized.contains("[::1]"))
        assertFalse(sanitized.contains("private.example.org"))
        assertFalse(sanitized.contains("person@example.net"))
        assertFalse(sanitized.contains("abcdefghijklmnopqrstuvwxyzABCDEF"))
        assertFalse(sanitized.contains("https://"))
        assertTrue(sanitized.contains("<redacted-config>"))
        assertTrue(sanitized.contains("<redacted-uuid>"))
        assertTrue(sanitized.contains("<redacted-ip>"))
        assertTrue(sanitized.contains("<redacted-host>"))
    }

    @Test
    fun `sanitize preserves internal Kotlin JVM native filenames and oob markers while redacting domains`() {
        val raw = "err=java.net.SocketTimeoutException at com.arena.vpn.vless.VlessWsEngineSession(VlessWsEngineSession.kt:842) " +
            "lib=libshroudlycore_jni.so store=arena_store_v1.json cfg=aether-masque.toml tun=hev_vless_tunnel.yml " +
            "strat=oob.0,0 peer=my-edge.cloudflare-worker.dev:443 other=secret.so"

        val out = ArenaDiagnostics.sanitize(raw)

        assertTrue(out.contains("java.net.SocketTimeoutException"))
        assertTrue(out.contains("com.arena.vpn.vless.VlessWsEngineSession"))
        assertTrue(out.contains("VlessWsEngineSession.kt:842"))
        assertTrue(out.contains("libshroudlycore_jni.so"))
        assertTrue(out.contains("arena_store_v1.json"))
        assertTrue(out.contains("aether-masque.toml"))
        assertTrue(out.contains("hev_vless_tunnel.yml"))
        assertTrue(out.contains("oob.0,0"))
        assertFalse(out.contains("my-edge.cloudflare-worker.dev"))
        assertFalse(out.contains("secret.so"))
        assertTrue(out.contains("<redacted-host>"))
    }

    @Test
    fun `flight recorder coalesces rapid keystroke diffs enforces ring cap and excludes PII`() {
        ArenaFlightRecorder.clear()

        val s0 = GlobalSettings(tunMtu = 1280)
        val s1 = s0.copy(
            tunMtu = 1300,
            vlessLabUri = "vless://123e4567-e89b-42d3-a456-426614174000@secret-host.org:443#mine",
            vlessCustomCleanIps = "198.51.100.77:443",
            shroudlyCustomDnsServer = "https://my-private-dns.example.org/dns-query",
            selectedApps = setOf("org.telegram.messenger", "com.instagram.android"),
            vlessSavedProfiles = listOf(SavedVlessProfile(id = "p1", name = "MyPrivateServer", uri = "vless://x"))
        )
        val s2 = s1.copy(tunMtu = 1400)

        ArenaFlightRecorder.recordSettingsDiff(s0, s1, nowMs = 1_000L)
        // Rapid consecutive edit to tunMtu within 500ms coalesces 1280 -> 1300 + 1300 -> 1400 into 1280 -> 1400
        ArenaFlightRecorder.recordSettingsDiff(s1, s2, nowMs = 1_250L)

        val snap = ArenaFlightRecorder.snapshot()
        val combined = snap.joinToString("\n") { it.message }
        assertTrue(combined.contains("[CFG-DIFF] tunMtu: 1280 -> 1400"))
        assertTrue(combined.contains("[CFG-DIFF] selectedAppsCount: 0 -> 2"))
        assertFalse(combined.contains("secret-host.org"))
        assertFalse(combined.contains("198.51.100.77"))
        assertFalse(combined.contains("my-private-dns"))
        assertFalse(combined.contains("org.telegram.messenger"))
        assertFalse(combined.contains("MyPrivateServer"))

        // Verify ring buffer cap (MAX_BREADCRUMBS = 350)
        for (i in 1..420) {
            ArenaFlightRecorder.recordUiAction("Test", "Action_$i", nowMs = 10_000L + i * 1_000L)
        }
        assertEquals(ArenaFlightRecorder.MAX_BREADCRUMBS, ArenaFlightRecorder.snapshot().size)
        ArenaFlightRecorder.clear()
    }

    @Test
    fun `buildReportV2 includes user bug note sense verdict config snapshot crash tail and breadcrumbs`() {
        val sense = NetworkSenseSnapshot(
            isWifi = true,
            ipv4Reachable = true,
            ipv4RttMs = 31L,
            ipv6KernelRoutePresent = true,
            ipv6WireReachable = false,
            ipv6PhantomDetected = true,
            quicUdp443Open = false,
            recommendedTunMtu = 1400,
            ipVerdict = SenseIpVerdict.IPV4_ONLY,
            elapsedMs = 390L
        )
        val settings = GlobalSettings(engineMode = CoreEngineMode.SHROUDLY_DIRECT)
        val report = ArenaDiagnostics.buildReportV2(
            metadata = linkedMapOf("app_version" to "2.5.0-test"),
            logs = listOf(log(10, "[Shroudly] Started on 127.0.0.1:1819")),
            breadcrumbs = listOf(log(5, "[UI-ACT] screen=Home action=ConnectTapped engine=SHROUDLY_DIRECT")),
            effectiveConfig = ArenaFlightRecorder.buildEffectiveConfigSnapshot(settings),
            sense = sense,
            issueCategory = BugIssueCategory.YOUTUBE_INSTAGRAM,
            userNote = "YouTube stuck on my server my-secret.org and 203.0.113.9",
            lastCrashRaw = "java.lang.IllegalStateException: test at VlessWsEngineSession.kt:120",
            generatedAt = Instant.parse("2026-11-08T12:00:00Z")
        )

        assertTrue(report.contains("Arena Diagnostics Report v2 (Flight-Recorder)"))
        assertTrue(report.contains("issue_category=youtube_instagram"))
        assertFalse(report.contains("my-secret.org"))
        assertFalse(report.contains("203.0.113.9"))
        assertTrue(report.contains("ipv6_phantom_ra=true"))
        assertTrue(report.contains("engine_mode=SHROUDLY_DIRECT"))
        assertTrue(report.contains("VlessWsEngineSession.kt:120"))
        assertTrue(report.contains("[UI-ACT] screen=Home action=ConnectTapped"))
        assertTrue(report.contains("[Shroudly] Started on <redacted-ip>"))
    }

    @Test
    fun `diagnostic counters and timestamps remain readable after redaction`() {
        val report = ArenaDiagnostics.buildReport(
            metadata = mapOf("engine" to "VLESS_ENGINE"),
            logs = listOf(
                log(1, "[VLESS-UDP] event=v2-failure stage=reader type=SocketTimeoutException failures=1"),
                log(2, "[VLESS-UDP] event=v2-health activeStreams=2 opened=3 reused=4 responses=5 failures=1")
            ),
            generatedAt = Instant.EPOCH
        )

        assertTrue(report.contains("failure_events=1"))
        assertTrue(report.contains("response_or_health_summaries=1"))
        assertTrue(report.contains("type=SocketTimeoutException"))
        assertTrue(report.contains("responses=5"))
        assertTrue(report.contains("1970-01-01T00:00:00.001Z"))
    }

    @Test
    fun `log cap retains newest evidence`() {
        val formatted = ArenaDiagnostics.formatLogs(
            logs = listOf(log(1, "old"), log(2, "middle"), log(3, "new")),
            maxLogs = 2
        )

        assertFalse(formatted.contains(" old"))
        assertTrue(formatted.contains("middle"))
        assertTrue(formatted.contains("new"))
        assertEquals(2, formatted.lines().size)
    }

    @Test
    fun `large exports stay shareable and preserve the latest complete lines`() {
        val formatted = ArenaDiagnostics.formatLogs(
            logs = (1L..150L).map { seq -> log(seq, "event=$seq " + "xy ".repeat(634)) }
        )

        assertTrue(formatted.length <= 192_100)
        assertTrue(formatted.startsWith("<older logs omitted>\n"))
        assertTrue(formatted.contains("event=150 "))
        assertFalse(formatted.contains("event=1 "))
    }

    private fun log(seq: Long, message: String): CoreLogItem = CoreLogItem(
        seq = seq,
        tsMs = seq,
        level = "INFO",
        message = message
    )
}
