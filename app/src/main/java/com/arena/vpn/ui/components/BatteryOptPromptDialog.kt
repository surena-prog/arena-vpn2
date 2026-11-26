package com.arena.vpn.ui.components

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.service.OemPowerProfile

@Composable
fun BatteryOptPromptDialog(
    lang: AppLanguage,
    oemProfile: OemPowerProfile,
    onGrant: () -> Unit,
    onSnoozeWeek: () -> Unit,
    onDismiss: () -> Unit
) {
    val isFa = lang == AppLanguage.PERSIAN
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (isFa) "پایداری اتصال در پس‌زمینه" else "Keep the connection running in the background") },
        text = {
            val base = if (isFa) "محدودیت باتری ممکن است باعث قطع اتصال در پس‌زمینه شود. حذف این محدودیت می‌تواند به پایداری کمک کند، اما ممکن است مصرف باتری را افزایش دهد."
                else "Battery restrictions may interrupt the connection in the background. Removing the restriction may help, but can increase battery usage."
            val guidance = if (oemProfile == OemPowerProfile.XIAOMI_HYPEROS_MIUI) {
                if (isFa) " در شیائومی ممکن است لازم باشد Battery Saver برنامه را جداگانه روی No restrictions بگذارید."
                else " On Xiaomi you may also need to set the app's Battery Saver to No restrictions."
            } else {
                if (isFa) " تنظیمات سازنده هم ممکن است جداگانه نیاز به تغییر داشته باشند."
                else " Your device may also have separate manufacturer settings."
            }
            Text(base + guidance)
        },
        confirmButton = {
            Button(onClick = onGrant) { Text(if (isFa) "تنظیمات باتری" else "Battery settings") }
        },
        dismissButton = {
            androidx.compose.foundation.layout.Row {
                TextButton(onClick = onSnoozeWeek) { Text(if (isFa) "۷ روز بعد" else "Later (7 days)") }
                TextButton(onClick = onDismiss) { Text(if (isFa) "دیگر نپرس" else "Don't ask again") }
            }
        }
    )
}
