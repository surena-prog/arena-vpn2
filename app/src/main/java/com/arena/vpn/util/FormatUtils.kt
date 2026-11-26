package com.arena.vpn.util

import java.util.Locale

object FormatUtils {

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.US, "%.1f MB", mb)
        val gb = mb / 1024.0
        return String.format(Locale.US, "%.2f GB", gb)
    }

    fun formatSpeed(bytesPerSec: Long): String {
        if (bytesPerSec <= 0L) return "0 B/s"
        return "${formatBytes(bytesPerSec)}/s"
    }

    fun formatDuration(totalSecs: Long): String {
        val secs = totalSecs.coerceAtLeast(0L)
        val h = secs / 3600
        val m = (secs % 3600) / 60
        val s = secs % 60
        return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    }

    fun countryFlag(countryCode: String): String {
        val code = countryCode.trim().uppercase(Locale.US)
        if (code.length != 2 || !code.all { it in 'A'..'Z' }) return "🌐"
        val first = Character.codePointAt(code, 0) - 0x41 + 0x1F1E6
        val second = Character.codePointAt(code, 1) - 0x41 + 0x1F1E6
        return String(Character.toChars(first)) + String(Character.toChars(second))
    }

    fun countryDisplay(countryCode: String, colo: String = ""): String {
        val cc = countryCode.trim().uppercase(Locale.US)
        if (cc.isEmpty()) return if (colo.isNotBlank()) colo else "—"
        val flag = countryFlag(cc)
        return if (colo.isNotBlank()) "$flag $cc • $colo" else "$flag $cc"
    }
}
