package com.arena.vpn.util

import android.content.Context

/**
 * Registered refresh hooks for external presentation surfaces (home-screen
 * widgets). The service and the view model must not import the widget
 * package — presentation sits *above* service, so a direct
 * `ArenaCompactWidgetProvider.updateAllWidgets(...)` call closed a
 * service<->widget package cycle.
 *
 * [ArenaApplication] registers the concrete providers once per process at
 * application start (the manifest `Application` class runs before any
 * activity, service or receiver in every process, including `:vpn`).
 * Callers then trigger a refresh through [refreshAll] with no compile-time
 * dependency on the widget package.
 */
object SurfaceRefresh {
    private val hooks = java.util.concurrent.CopyOnWriteArrayList<(Context) -> Unit>()

    /** Adds a refresh hook. Idempotent per lambda identity; safe to call from any process. */
    fun register(hook: (Context) -> Unit) {
        hooks.add(hook)
    }

    /**
     * Runs every registered hook, isolating failures: one broken surface must
     * never prevent the others from updating (each provider already wraps its
     * own body in runCatching; this is belt and braces for hook-level bugs).
     */
    fun refreshAll(context: Context) {
        for (hook in hooks) {
            runCatching { hook(context) }
        }
    }
}
