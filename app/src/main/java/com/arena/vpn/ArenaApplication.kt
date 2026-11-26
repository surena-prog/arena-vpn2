package com.arena.vpn

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import android.os.Looper
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter

class ArenaApplication : Application() {

    override fun onCreate() {
        super.onCreate()
        installCrashResilienceGuard()
        createNotificationChannels()
    }

    private fun installCrashResilienceGuard() {
        val previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                val trace = sw.toString().take(4096)
                val summary = "[CrashGuard] Uncaught ${throwable.javaClass.simpleName} on '${thread.name}': ${throwable.message}"
                ShroudlyLogBuffer.append("ERROR", summary)
                File(filesDir, LAST_CRASH_FILE).writeText(
                    "ts=${System.currentTimeMillis()} thread=${thread.name}\n$trace"
                )
            }
            val mainThread = Looper.getMainLooper()?.thread
            if (thread === mainThread && previousHandler != null) {
                previousHandler.uncaughtException(thread, throwable)
            }
            // Background worker thread throwables are logged safely without killing the process!
        }
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val channel = NotificationChannel(
                CHANNEL_VPN_STATUS,
                "Arena Tunnel Status",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Persistent status and quick controls for the active Aether tunnel"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    companion object {
        const val CHANNEL_VPN_STATUS = "arena_vpn_tunnel_status"
        const val LAST_CRASH_FILE = "arena_last_crash.log"
    }
}
