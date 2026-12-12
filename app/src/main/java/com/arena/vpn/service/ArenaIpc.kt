package com.arena.vpn.service

import android.util.Log
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.CoreEngineMode
import com.arena.vpn.model.RuntimeTelemetry
import com.arena.vpn.model.ShroudlyChainMode
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.model.VpnRunMode
import com.arena.vpn.util.SurfaceRefresh

object ArenaIpc {
    const val ACTION_CONNECT = "com.arena.vpn.action.CONNECT"
    const val ACTION_RECONNECT = "com.arena.vpn.action.RECONNECT"
    const val ACTION_DISCONNECT = "com.arena.vpn.action.DISCONNECT"
    const val ACTION_TOGGLE = "com.arena.vpn.action.TOGGLE"
    const val ACTION_SURFACE_TOGGLE = "com.arena.vpn.action.SURFACE_TOGGLE"
    const val ACTION_SURFACE_CONNECT = "com.arena.vpn.action.SURFACE_CONNECT"
    const val ACTION_SURFACE_CYCLE = "com.arena.vpn.action.SURFACE_CYCLE"
    const val ACTION_CYCLE_PROFILE = "com.arena.vpn.action.CYCLE_PROFILE"
    const val ACTION_PROBE_EXIT = "com.arena.vpn.action.PROBE_EXIT"
    const val ACTION_FETCH_LOGS = "com.arena.vpn.action.FETCH_LOGS"
    const val ACTION_CLEAR_LOGS = "com.arena.vpn.action.CLEAR_LOGS"
    const val ACTION_REGISTER_IDENTITY = "com.arena.vpn.action.REGISTER_IDENTITY"
    const val ACTION_ZT_REQUEST_CODE = "com.arena.vpn.action.ZT_REQUEST_CODE"
    const val ACTION_ZT_SUBMIT_CODE = "com.arena.vpn.action.ZT_SUBMIT_CODE"
    const val ACTION_ZT_SERVICE_SIGNIN = "com.arena.vpn.action.ZT_SERVICE_SIGNIN"
    const val ACTION_DIAGNOSE_NETWORK = "com.arena.vpn.action.DIAGNOSE_NETWORK"
    const val ACTION_CLEAR_NET_CACHE = "com.arena.vpn.action.CLEAR_NET_CACHE"
    const val ACTION_START_SMART_SCAN = "com.arena.vpn.action.START_SMART_SCAN"
    const val ACTION_CANCEL_SMART_SCAN = "com.arena.vpn.action.CANCEL_SMART_SCAN"
    const val ACTION_REFRESH_SHROUDLY_ADBLOCK = "com.arena.vpn.action.REFRESH_SHROUDLY_ADBLOCK"
    const val ACTION_FETCH_SHROUDLY_LEARNED = "com.arena.vpn.action.FETCH_SHROUDLY_LEARNED"
    const val ACTION_FORGET_SHROUDLY_LEARNED = "com.arena.vpn.action.FORGET_SHROUDLY_LEARNED"
    const val ACTION_APPLY_SHROUDLY_BLOCKCHECK = "com.arena.vpn.action.APPLY_SHROUDLY_BLOCKCHECK"
    const val ACTION_START_SHROUDLY_BLOCKCHECK = "com.arena.vpn.action.START_SHROUDLY_BLOCKCHECK"
    const val ACTION_CANCEL_SHROUDLY_BLOCKCHECK = "com.arena.vpn.action.CANCEL_SHROUDLY_BLOCKCHECK"
    const val ACTION_SWITCH_TO_AETHER_NOW = "com.arena.vpn.action.SWITCH_TO_AETHER_NOW"
    const val ACTION_CHAIN_SHROUDLY_EXIT_NOW = "com.arena.vpn.action.CHAIN_SHROUDLY_EXIT_NOW"
    const val ACTION_RUN_LEAK_TEST = "com.arena.vpn.action.RUN_LEAK_TEST"
    const val ACTION_START_VLESS_CLEAN_SCAN = "com.arena.vpn.action.START_VLESS_CLEAN_SCAN"
    const val ACTION_CANCEL_VLESS_CLEAN_SCAN = "com.arena.vpn.action.CANCEL_VLESS_CLEAN_SCAN"
    const val ACTION_APPLY_VLESS_CLEAN_IP = "com.arena.vpn.action.APPLY_VLESS_CLEAN_IP"
    const val ACTION_SYNC_VLESS_CLEAN_POOL = "com.arena.vpn.action.SYNC_VLESS_CLEAN_POOL"
    const val ACTION_REFRESH_VLESS_TUNING = "com.arena.vpn.action.REFRESH_VLESS_TUNING"
    const val ACTION_RUN_SMART_SENSE = "com.arena.vpn.action.RUN_SMART_SENSE"
    const val ACTION_SYNC_SHROUDLY_RULES = "com.arena.vpn.action.SYNC_SHROUDLY_RULES"
    const val ACTION_SHROUDLY_DOMAIN_ACTION = "com.arena.vpn.action.SHROUDLY_DOMAIN_ACTION"

    const val BROADCAST_TELEMETRY = "com.arena.vpn.broadcast.TELEMETRY"
    const val BROADCAST_LOGS = "com.arena.vpn.broadcast.LOGS"
    const val BROADCAST_OPERATION_RESULT = "com.arena.vpn.broadcast.OP_RESULT"
    const val BROADCAST_STORE_UPDATED = "com.arena.vpn.broadcast.STORE_UPDATED"
    const val BROADCAST_SMART_SCAN = "com.arena.vpn.broadcast.SMART_SCAN"
    const val BROADCAST_SHROUDLY_LEARNED = "com.arena.vpn.broadcast.SHROUDLY_LEARNED"
    const val BROADCAST_SHROUDLY_BLOCKCHECK = "com.arena.vpn.broadcast.SHROUDLY_BLOCKCHECK"
    const val BROADCAST_VLESS_CLEAN_SCAN = "com.arena.vpn.broadcast.VLESS_CLEAN_SCAN"
    const val BROADCAST_CMD_DISCONNECT = "com.arena.vpn.broadcast.CMD_DISCONNECT"

    const val EXTRA_PROFILE_ID = "extra_profile_id"
    const val EXTRA_ENGINE_MODE = "extra_engine_mode"
    /**
     * Set on the [VpnPermissionLaunchActivity] trampoline hand-off when the caller wanted a
     * keep-TUN reconnect (`triggerReconnect` / `triggerSwitchToAetherTunnel` /
     * `triggerChainShroudlyExit`). Without it the trampoline's consent path completes with a
     * plain `ACTION_CONNECT`, which rebuilds tun0 and loses the soft-rebind semantics the
     * direct (already-consented) path would have used.
     */
    const val EXTRA_IS_RECONNECT = "extra_is_reconnect"
    const val EXTRA_WIDGET_ID = "extra_widget_id"
    const val EXTRA_SHROUDLY_CHAIN_MODE = "extra_shroudly_chain_mode"
    const val EXTRA_SMART_SCAN_DEEP = "extra_smart_scan_deep"
    const val EXTRA_SMART_SCAN_PACK = "extra_smart_scan_pack"
    const val EXTRA_SMART_SCAN_JSON = "extra_smart_scan_json"
    const val EXTRA_SHROUDLY_LEARNED_JSON = "extra_shroudly_learned_json"
    const val EXTRA_BLOCKCHECK_TOKEN = "extra_blockcheck_token"
    const val EXTRA_BLOCKCHECK_MEASURED = "extra_blockcheck_measured"
    const val EXTRA_BLOCKCHECK_EXPECTED_ENGINE = "extra_blockcheck_expected_engine"
    const val EXTRA_BLOCKCHECK_EXPECTED_CUSTOM = "extra_blockcheck_expected_custom"
    const val EXTRA_BLOCKCHECK_PACK = "extra_blockcheck_pack"
    const val EXTRA_BLOCKCHECK_CUSTOM_HOSTS = "extra_blockcheck_custom_hosts"
    const val EXTRA_BLOCKCHECK_JSON = "extra_blockcheck_json"
    const val EXTRA_VLESS_SCAN_DEEP = "extra_vless_scan_deep"
    const val EXTRA_VLESS_SCAN_JSON = "extra_vless_scan_json"
    const val EXTRA_VLESS_CLEAN_ENDPOINT = "extra_vless_clean_endpoint"
    const val EXTRA_VLESS_CLEAN_RTT_MS = "extra_vless_clean_rtt_ms"
    const val EXTRA_VLESS_VIA_TUNNEL = "extra_vless_via_tunnel"
    const val EXTRA_TELEMETRY_JSON = "extra_telemetry_json"
    const val EXTRA_LOGS_JSON = "extra_logs_json"
    const val EXTRA_SINCE_SEQ = "extra_since_seq"
    const val EXTRA_MAX_LEVEL = "extra_max_level"
    const val EXTRA_REGISTER_WHICH = "extra_register_which"
    const val EXTRA_ZT_TEAM = "extra_zt_team"
    const val EXTRA_ZT_EMAIL = "extra_zt_email"
    const val EXTRA_ZT_SESSION = "extra_zt_session"
    const val EXTRA_ZT_CODE = "extra_zt_code"
    const val EXTRA_ZT_CLIENT_ID = "extra_zt_client_id"
    const val EXTRA_ZT_CLIENT_SECRET = "extra_zt_client_secret"
    const val EXTRA_OP_KIND = "extra_op_kind"
    const val EXTRA_OP_OK = "extra_op_ok"
    const val EXTRA_OP_MESSAGE = "extra_op_message"
    const val EXTRA_OP_TOKEN = "extra_op_token"
    const val EXTRA_OP_SESSION = "extra_op_session"
    const val EXTRA_SHROUDLY_DOMAIN_VERB = "extra_shroudly_domain_verb"
    const val EXTRA_SHROUDLY_DOMAIN_TARGET = "extra_shroudly_domain_target"

    /**
     * Safely initiates connection from any surface (MainActivity, Widget, Quick Settings Tile, BootReceiver).
     * Automatically handles first-run Android VPN permission dialog via VpnPermissionLaunchActivity if needed.
     */
    fun triggerToggle(
        context: Context,
        explicitProfileId: String? = null,
        explicitEngineMode: CoreEngineMode? = null
    ) {
        val runtime = ArenaRepository.loadRuntime(context)
        if (runtime.phase.isConnectedOrConnecting) {
            triggerDisconnect(context)
        } else {
            triggerConnect(context, explicitProfileId, explicitEngineMode)
        }
    }

    fun triggerConnect(
        context: Context,
        explicitProfileId: String? = null,
        explicitEngineMode: CoreEngineMode? = null
    ) {
        var store = ArenaRepository.loadStore(context)
        // Base snapshot for the merge in `saveStore()`: a field the caller does not touch here
        // keeps whatever the other process wrote meanwhile (`BUG-2026-050`).
        val loaded = store
        var changed = false
        if (explicitProfileId != null && store.profiles.any { it.id == explicitProfileId }) {
            store = store.copy(activeProfileId = explicitProfileId)
            changed = true
        }
        if (explicitEngineMode != null && store.settings.engineMode != explicitEngineMode) {
            store = store.copy(settings = store.settings.copy(engineMode = explicitEngineMode))
            changed = true
        }
        if (changed) {
            ArenaRepository.saveStore(context, store, previous = loaded)
        }
        val effectiveEngine = explicitEngineMode ?: store.settings.engineMode
        val needsVpnConsent = store.settings.vpnMode == VpnRunMode.TUN_VPN &&
            VpnService.prepare(context) != null
        Log.i(TAG, "triggerConnect needsVpnConsent=$needsVpnConsent engine=$effectiveEngine")

        if (needsVpnConsent) {
            val permIntent = Intent().setClassName(context, "com.arena.vpn.ui.VpnPermissionLaunchActivity").apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                if (explicitProfileId != null) putExtra(EXTRA_PROFILE_ID, explicitProfileId)
                putExtra(EXTRA_ENGINE_MODE, effectiveEngine.name)
            }
            runCatching { context.startActivity(permIntent) }
        } else {
            val svcIntent = Intent(context, ArenaVpnService::class.java).apply {
                action = ACTION_CONNECT
                if (explicitProfileId != null) putExtra(EXTRA_PROFILE_ID, explicitProfileId)
                putExtra(EXTRA_ENGINE_MODE, effectiveEngine.name)
            }
            startForegroundVpnSafely(context, svcIntent)
        }
    }

    fun triggerReconnect(
        context: Context,
        explicitProfileId: String? = null,
        explicitEngineMode: CoreEngineMode? = null
    ) {
        var store = ArenaRepository.loadStore(context)
        // Base snapshot for the merge in `saveStore()`: a field the caller does not touch here
        // keeps whatever the other process wrote meanwhile (`BUG-2026-050`).
        val loaded = store
        var changed = false
        if (explicitProfileId != null && store.profiles.any { it.id == explicitProfileId }) {
            store = store.copy(activeProfileId = explicitProfileId)
            changed = true
        }
        if (explicitEngineMode != null && store.settings.engineMode != explicitEngineMode) {
            store = store.copy(settings = store.settings.copy(engineMode = explicitEngineMode))
            changed = true
        }
        if (changed) {
            ArenaRepository.saveStore(context, store, previous = loaded)
        }
        val effectiveEngine = explicitEngineMode ?: store.settings.engineMode
        val needsVpnConsent = store.settings.vpnMode == VpnRunMode.TUN_VPN &&
            VpnService.prepare(context) != null

        if (needsVpnConsent) {
            val permIntent = Intent().setClassName(context, "com.arena.vpn.ui.VpnPermissionLaunchActivity").apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                if (explicitProfileId != null) putExtra(EXTRA_PROFILE_ID, explicitProfileId)
                putExtra(EXTRA_ENGINE_MODE, effectiveEngine.name)
                putExtra(EXTRA_IS_RECONNECT, true)
            }
            runCatching { context.startActivity(permIntent) }
        } else {
            val svcIntent = Intent(context, ArenaVpnService::class.java).apply {
                action = ACTION_RECONNECT
                if (explicitProfileId != null) putExtra(EXTRA_PROFILE_ID, explicitProfileId)
                putExtra(EXTRA_ENGINE_MODE, effectiveEngine.name)
            }
            startForegroundVpnSafely(context, svcIntent)
        }
    }

    fun triggerDisconnect(context: Context): Boolean {
        val runtime = ArenaRepository.loadRuntime(context)
        val vpnAlive = ArenaRepository.isVpnProcessRunning(context)
        if (!vpnAlive) {
            if (runtime.phase != TunnelPhase.DISCONNECTED) {
                ArenaRepository.saveRuntime(context, RuntimeTelemetry(phase = TunnelPhase.DISCONNECTED))
                refreshExternalSurfaces(context)
            }
            return false
        }
        // 1. Primary path: explicit same-package broadcast to live :vpn receiver (<2ms, immune to
        //    Android 8-15 background startService IllegalStateException & OEM/MIUI service blockers).
        val broadcastSent = runCatching {
            context.sendBroadcast(
                Intent(BROADCAST_CMD_DISCONNECT).setPackage(context.packageName)
            )
            true
        }.getOrDefault(false)
        // 2. Secondary path when caller is in foreground (:ui open or trampoline Activity).
        val svcIntent = Intent(context, ArenaVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val serviceStarted = runCatching {
            context.startService(svcIntent)
            true
        }.getOrDefault(false)
        return broadcastSent || serviceStarted
    }

    fun refreshExternalSurfaces(context: Context) {
        SurfaceRefresh.refreshAll(context)
        runCatching {
            TileService.requestListeningState(
                context,
                ComponentName(context, ArenaTileService::class.java)
            )
        }
    }

    fun triggerRefreshShroudlyAdBlock(context: Context) {
        val svcIntent = Intent(context, ArenaVpnService::class.java).apply {
            action = ACTION_REFRESH_SHROUDLY_ADBLOCK
        }
        runCatching {
            context.startService(svcIntent)
        }
    }

    fun triggerSwitchToAetherTunnel(context: Context) {
        val store = ArenaRepository.loadStore(context)
        val updated = store.copy(
            settings = store.settings.copy(engineMode = CoreEngineMode.AETHER_TUNNEL)
        )
        ArenaRepository.saveStore(context, updated, previous = store)
        context.sendBroadcast(
            Intent(BROADCAST_STORE_UPDATED).setPackage(context.packageName)
        )
        val needsVpnConsent = updated.settings.vpnMode == VpnRunMode.TUN_VPN &&
            VpnService.prepare(context) != null
        if (needsVpnConsent) {
            val permIntent = Intent().setClassName(context, "com.arena.vpn.ui.VpnPermissionLaunchActivity").apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra(EXTRA_ENGINE_MODE, CoreEngineMode.AETHER_TUNNEL.name)
                putExtra(EXTRA_IS_RECONNECT, true)
            }
            runCatching { context.startActivity(permIntent) }
        } else {
            val svcIntent = Intent(context, ArenaVpnService::class.java).apply {
                action = ACTION_SWITCH_TO_AETHER_NOW
                putExtra(EXTRA_ENGINE_MODE, CoreEngineMode.AETHER_TUNNEL.name)
            }
            startForegroundVpnSafely(context, svcIntent)
        }
    }

    fun triggerChainShroudlyExit(
        context: Context,
        chainMode: ShroudlyChainMode = ShroudlyChainMode.WARP
    ) {
        val store = ArenaRepository.loadStore(context)
        val updated = store.copy(
            settings = store.settings.copy(
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = chainMode
            )
        )
        ArenaRepository.saveStore(context, updated, previous = store)
        context.sendBroadcast(
            Intent(BROADCAST_STORE_UPDATED).setPackage(context.packageName)
        )
        val needsVpnConsent = updated.settings.vpnMode == VpnRunMode.TUN_VPN &&
            VpnService.prepare(context) != null
        if (needsVpnConsent) {
            val permIntent = Intent().setClassName(context, "com.arena.vpn.ui.VpnPermissionLaunchActivity").apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra(EXTRA_ENGINE_MODE, CoreEngineMode.SHROUDLY_DIRECT.name)
                putExtra(EXTRA_IS_RECONNECT, true)
            }
            runCatching { context.startActivity(permIntent) }
        } else {
            val svcIntent = Intent(context, ArenaVpnService::class.java).apply {
                action = ACTION_CHAIN_SHROUDLY_EXIT_NOW
                putExtra(EXTRA_ENGINE_MODE, CoreEngineMode.SHROUDLY_DIRECT.name)
                putExtra(EXTRA_SHROUDLY_CHAIN_MODE, chainMode.name)
            }
            startForegroundVpnSafely(context, svcIntent)
        }
    }

    private fun startForegroundVpnSafely(context: Context, svcIntent: Intent) {
        runCatching {
            ContextCompat.startForegroundService(context, svcIntent)
        }.onFailure { fgError ->
            Log.w(TAG, "startForegroundService failed: $fgError — falling back to startService")
            runCatching { context.startService(svcIntent) }
                .onFailure { plainError ->
                    Log.e(TAG, "startService fallback failed: $plainError")
                }
        }
    }

    private const val TAG = "ArenaIpc"
}
