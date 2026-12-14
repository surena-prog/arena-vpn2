package com.arena.vpn

import android.app.Application
import android.os.Looper
import com.arena.vpn.service.ServiceNotificationManager
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.util.SurfaceRefresh
import com.arena.vpn.widget.ArenaCompactWidgetProvider
import com.arena.vpn.widget.ArenaControlWidgetProvider
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter

class ArenaApplication : Application() {

    override fun onCreate() {
        super.onCreate()
        installCrashResilienceGuard()
        // createNotificationChannel is a binder call into system_server, and
        // loadStore inside it adds file+JSON work — during the permission/role
        // congestion seen in CI that blocked handleBindApplication for >5s and
        // ANR'd every process spawn in ArenaApplication.onCreate (netreg
        // 4ccd722 artifact diag: tail frames
        // Instrumentation.callApplicationOnCreate -> ArenaApplication.onCreate).
        // Bind must never wait on it: run it on a daemon thread; the service
        // memo-guarantees the channel again before startForeground.
        Thread({
            // Class-init warmup, before anything else on this thread:
            // handleCreateService runs ArenaVpnService.<init> on the main
            // thread, and its TelemetryManager field touches RuntimeTelemetry's
            // <clinit> (kotlinx-serialization companion). On a starved runner
            // that clinit alone burned the 20s "executing service" budget —
            // netreg run 49224122304: anr= RuntimeTelemetry.<clinit> ←
            // handleCreateService,1.25s CPU in 20s wall. Class init runs once
            // per classloader; trigger it here, at process start, so the
            // service create finds it already done (best-effort head start
            // over the main thread's next message).
            runCatching { com.arena.vpn.service.TelemetryManager() }
            runCatching { ServiceNotificationManager.createChannel(this@ArenaApplication) }
        }, "arena-channel-init").start()
        // Register widget refresh hooks here (once per process, before any component
        // runs) so service/ui can trigger SurfaceRefresh without importing widget/.
        SurfaceRefresh.register { ArenaControlWidgetProvider.updateAllWidgets(it) }
        SurfaceRefresh.register { ArenaCompactWidgetProvider.updateAllWidgets(it) }
    }

    private fun installCrashResilienceGuard() {
        val previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                val trace = sw.toString().take(4096)
                val summary = "[CrashGuard] Uncaught ${throwable.javaClass.simpleName} on '${thread.name}': ${throwable.message}"
                LogBuffer.append("ERROR", summary)
                File(filesDir, LogBuffer.LAST_CRASH_FILE).writeText(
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

}
