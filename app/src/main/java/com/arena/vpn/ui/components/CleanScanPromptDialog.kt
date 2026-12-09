package com.arena.vpn.ui.components

import androidx.compose.foundation.layout.Row
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import com.arena.vpn.model.AppLanguage

/**
 * Non-intrusive pre-connect offer shown once when the engine is VLESS under the MANUAL_ONLY
 * Clean-IP policy and no scanned endpoint is saved yet: the user can run a quick scan now,
 * connect straight to the profile's own host, or dismiss (no connect). Never blocks the
 * connect flow — every path resolves the prompt and moves on.
 */
@Composable
fun CleanScanPromptDialog(
    lang: AppLanguage,
    onScanNow: () -> Unit,
    onConnectWithoutScan: () -> Unit,
    onCancel: () -> Unit
) {
    val isFa = lang == AppLanguage.PERSIAN
    AlertDialog(
        onDismissRequest = onCancel,
        title = {
            Text(if (isFa) "اسکن IP تمیز انجام نشده" else "No clean IP scan yet")
        },
        text = {
            Text(
                if (isFa) {
                    "برای بهترین کیفیت اتصال VLESS، یک اسکن کوتاه IP تمیز بزنید. اگر عجله دارید، " +
                        "می‌توانید بدون اسکن با دامنهٔ خودِ پروفایل وصل شوید."
                } else {
                    "For the best VLESS quality, run a quick clean-IP scan first. In a hurry? " +
                        "Connect straight to the profile's own host without scanning."
                }
            )
        },
        confirmButton = {
            Button(onClick = onScanNow) { Text(if (isFa) "اسکن کن" else "Scan now") }
        },
        dismissButton = {
            Row {
                TextButton(onClick = onConnectWithoutScan) {
                    Text(if (isFa) "اتصال بدون اسکن" else "Connect without scan")
                }
                TextButton(onClick = onCancel) { Text(if (isFa) "انصراف" else "Cancel") }
            }
        }
    )
}
