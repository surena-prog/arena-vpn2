package com.arena.vpn.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.arena.vpn.data.ArenaRepository

/**
 * P4-03 — Secure automation receiver (Tasker / MacroDroid / Bixby).
 *
 * Disabled by default (settings.automationEnabled == false). When enabled,
 * every incoming intent must carry `extra_secret_pin` equal to
 * settings.automationSecretPin — otherwise ignored (no side effect, no
 * broadcast). This prevents any random app from toggling the VPN.
 *
 * Supported actions (all require pin):
 * - `com.arena.vpn.AUTOMATION_CONNECT`  → start VPN with active profile
 * - `com.arena.vpn.AUTOMATION_DISCONNECT` → stop tunnel
 */
class ArenaAutomationReceiver : BroadcastReceiver() {
    companion object {
        const val ACTION_AUTOMATION_CONNECT = "com.arena.vpn.AUTOMATION_CONNECT"
        const val ACTION_AUTOMATION_DISCONNECT = "com.arena.vpn.AUTOMATION_DISCONNECT"
        const val EXTRA_SECRET_PIN = "extra_secret_pin"
    }

    override fun onReceive(context: Context, intent: Intent) {
        val settings = runCatching { ArenaRepository.loadStore(context).settings }.getOrNull() ?: return
        if (!settings.automationEnabled) return
        val expected = settings.automationSecretPin.trim()
        if (expected.isEmpty()) return
        val provided = intent.getStringExtra(EXTRA_SECRET_PIN)?.trim().orEmpty()
        if (provided != expected) return

        when (intent.action) {
            ACTION_AUTOMATION_CONNECT -> {
                context.startService(Intent(context, ArenaVpnService::class.java).apply { action = ArenaIpc.ACTION_CONNECT })
            }
            ACTION_AUTOMATION_DISCONNECT -> {
                context.startService(Intent(context, ArenaVpnService::class.java).apply { action = ArenaIpc.ACTION_DISCONNECT })
            }
        }
    }
}
