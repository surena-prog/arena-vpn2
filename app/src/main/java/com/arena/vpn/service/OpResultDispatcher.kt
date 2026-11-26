package com.arena.vpn.service

import android.content.Context
import android.content.Intent

/**
 * Sprint 1 Slice 20 — Operation result broadcast extracted 1:1 from ArenaVpnService.
 */
object OpResultDispatcher {

    fun sendOpResult(
        context: Context,
        packageName: String,
        kind: String,
        ok: Boolean,
        message: String,
        token: String = "",
        session: Long = 0L,
        onBroadcast: (Intent) -> Unit
    ) {
        val intent = Intent(ArenaIpc.BROADCAST_OPERATION_RESULT).apply {
            setPackage(packageName)
            putExtra(ArenaIpc.EXTRA_OP_KIND, kind)
            putExtra(ArenaIpc.EXTRA_OP_OK, ok)
            putExtra(ArenaIpc.EXTRA_OP_MESSAGE, message)
            putExtra(ArenaIpc.EXTRA_OP_TOKEN, token)
            putExtra(ArenaIpc.EXTRA_OP_SESSION, session)
        }
        onBroadcast(intent)
    }
}
