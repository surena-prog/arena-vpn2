package com.arena.vpn.ui

import android.app.Activity
import android.appwidget.AppWidgetManager
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.CoreEngineMode
import com.arena.vpn.model.VpnRunMode
import com.arena.vpn.service.ArenaIpc

/**
 * Zero-chrome foreground trampoline Activity used by Home Screen Widgets (`4x2` & `1x1`) and
 * the Android Quick Settings Tile (`ArenaTileService`):
 * - Promotes the app UID to `PROCESS_STATE_TOP` for a single invisible frame so starting `:vpn`
 *   (`specialUse` ForegroundService) is 100% exempt from Android 12–15 `ForegroundServiceStartNotAllowedException`
 *   and OEM/MIUI/HyperOS cross-process background service restrictions.
 * - Seamlessly displays the system VPN consent dialog on first run and completes connect/reconnect on `RESULT_OK`.
 */
class VpnPermissionLaunchActivity : ComponentActivity() {

    private var requestedProfileId: String? = null
    private var requestedEngineMode: CoreEngineMode? = null
    private var requestedIsReconnect: Boolean = false

    private var consentRetries = 0

    private val vpnConsentLauncher: ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        Log.i(TAG, "consent result code=${result.resultCode} retry=$consentRetries")
        if (result.resultCode == Activity.RESULT_CANCELED &&
            storeNeedsConsent() && consentRetries < 10
        ) {
            // permissioncontroller can be ANR-killed under CI load and the
            // consent returns CANCELED instantly — retry with a stagger so
            // the permission stack can settle between attempts (a tight
            // retry loop was hammering the already-congested
            // system_server and every attempt bounced instantly).
            consentRetries++
            Log.i(TAG, "consent canceled but still needed — retry #$consentRetries")
            val retryPrep = VpnService.prepare(this)
            if (retryPrep == null) {
                finishQuietly()
                return@registerForActivityResult
            }
            window.decorView.postDelayed({
                if (!isFinishing && !isDestroyed) vpnConsentLauncher.launch(retryPrep)
            }, 2_000L)
            return@registerForActivityResult
        }
        if (result.resultCode == Activity.RESULT_OK) {
            if (requestedIsReconnect) {
                ArenaIpc.triggerReconnect(this, requestedProfileId, requestedEngineMode)
            } else {
                ArenaIpc.triggerConnect(this, requestedProfileId, requestedEngineMode)
            }
            ArenaIpc.refreshExternalSurfaces(this)
        }
        finishQuietly()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
        super.onCreate(savedInstanceState)
        handleSurfaceIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleSurfaceIntent(intent)
    }

    private fun handleSurfaceIntent(incoming: Intent?) {
        val action = incoming?.action.orEmpty()
        val widgetId = incoming?.getIntExtra(
            ArenaIpc.EXTRA_WIDGET_ID,
            AppWidgetManager.INVALID_APPWIDGET_ID
        ) ?: AppWidgetManager.INVALID_APPWIDGET_ID

        when (action) {
            ArenaIpc.ACTION_SURFACE_CYCLE -> {
                val (nextProfileId, nextEngine) =
                    ArenaRepository.cycleNextWidgetTargetForWidget(this, widgetId)
                sendBroadcast(
                    Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName)
                )
                ArenaIpc.refreshExternalSurfaces(this)
                val runtime = ArenaRepository.loadRuntime(this)
                if (runtime.phase.isConnectedOrConnecting) {
                    connectOrRequestConsent(
                        profileId = nextProfileId,
                        engineMode = nextEngine,
                        isReconnect = true
                    )
                } else {
                    finishQuietly()
                }
            }

            ArenaIpc.ACTION_SURFACE_TOGGLE -> {
                val runtime = ArenaRepository.loadRuntime(this)
                if (runtime.phase.isConnectedOrConnecting) {
                    ArenaIpc.triggerDisconnect(this)
                    ArenaIpc.refreshExternalSurfaces(this)
                    finishQuietly()
                } else {
                    val (resolvedProfileId, resolvedEngine) = resolveSurfaceTarget(incoming, widgetId)
                    connectOrRequestConsent(
                        profileId = resolvedProfileId,
                        engineMode = resolvedEngine,
                        isReconnect = false
                    )
                }
            }

            else -> {
                val (resolvedProfileId, resolvedEngine) = resolveSurfaceTarget(incoming, widgetId)
                connectOrRequestConsent(
                    profileId = resolvedProfileId,
                    engineMode = resolvedEngine,
                    // ArenaIpc hands off `triggerReconnect` / `triggerSwitchToAetherTunnel` /
                    // `triggerChainShroudlyExit` through this trampoline when VPN consent is
                    // still missing. Those paths are keep-TUN reconnects, so after the consent
                    // dialog completes them as reconnects instead of a full `ACTION_CONNECT`
                    // rebuild.
                    isReconnect = incoming?.getBooleanExtra(ArenaIpc.EXTRA_IS_RECONNECT, false) ?: false
                )
            }
        }
    }

    private fun resolveSurfaceTarget(
        incoming: Intent?,
        widgetId: Int
    ): Pair<String?, CoreEngineMode?> {
        val store = ArenaRepository.loadStore(this)
        if (widgetId != AppWidgetManager.INVALID_APPWIDGET_ID) {
            val overrideId = store.settings.widgetProfileOverrides[widgetId]
            if (!overrideId.isNullOrBlank() && store.profiles.any { it.id == overrideId }) {
                return overrideId to CoreEngineMode.AETHER_TUNNEL
            }
        }
        val explicitProfile = incoming?.getStringExtra(ArenaIpc.EXTRA_PROFILE_ID)
            ?.takeIf { it.isNotBlank() }
        val explicitEngine = incoming?.getStringExtra(ArenaIpc.EXTRA_ENGINE_MODE)
            ?.let { raw -> runCatching { CoreEngineMode.valueOf(raw) }.getOrNull() }
        return explicitProfile to explicitEngine
    }

    private fun storeNeedsConsent(): Boolean {
        val store = ArenaRepository.loadStore(this)
        return store.settings.vpnMode == VpnRunMode.TUN_VPN &&
            VpnService.prepare(this) != null
    }

    private fun connectOrRequestConsent(
        profileId: String?,
        engineMode: CoreEngineMode?,
        isReconnect: Boolean
    ) {
        requestedProfileId = profileId
        requestedEngineMode = engineMode
        requestedIsReconnect = isReconnect

        val store = ArenaRepository.loadStore(this)
        val prep = if (store.settings.vpnMode == VpnRunMode.TUN_VPN) {
            VpnService.prepare(this)
        } else {
            null
        }
        Log.i(
            TAG,
            "connect flow vpnMode=${store.settings.vpnMode} needsConsent=${prep != null} reconnect=$isReconnect"
        )

        if (prep != null) {
            vpnConsentLauncher.launch(prep)
        } else {
            if (isReconnect) {
                ArenaIpc.triggerReconnect(this, profileId, engineMode)
            } else {
                ArenaIpc.triggerConnect(this, profileId, engineMode)
            }
            ArenaIpc.refreshExternalSurfaces(this)
            finishQuietly()
        }
    }

    private fun finishQuietly() {
        finish()
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
    }

    companion object {
        private const val TAG = "VpnPermissionLaunch"
    }
}
