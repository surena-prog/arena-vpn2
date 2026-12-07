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
        ServiceNotificationManager.createChannel(this)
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
