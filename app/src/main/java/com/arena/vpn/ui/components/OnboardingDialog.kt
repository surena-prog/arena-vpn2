package com.arena.vpn.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp
import com.arena.vpn.model.AppLanguage

/**
 * One-time welcome sheet shown while `GlobalSettings.onboardingDone` is false. Confirms the
 * language (auto-detected on first install), states the three product promises — four engines,
 * user-initiated clean-IP scanning, on-device data — and offers a plain start or a test connect.
 * Back/outside counts as "Get started" so the sheet can never trap the user.
 */
@Composable
fun OnboardingDialog(
    lang: AppLanguage,
    onLanguage: (AppLanguage) -> Unit,
    onStart: () -> Unit,
    onTestConnect: () -> Unit
) {
    val isFa = lang == AppLanguage.PERSIAN
    AlertDialog(
        onDismissRequest = onStart,
        title = { Text(if (isFa) "به Arena خوش آمدید 🚀" else "Welcome to Arena 🚀") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = isFa,
                        onClick = { onLanguage(AppLanguage.PERSIAN) },
                        label = { Text("فارسی (RTL)") }
                    )
                    FilterChip(
                        selected = !isFa,
                        onClick = { onLanguage(AppLanguage.ENGLISH) },
                        label = { Text("English (LTR)") }
                    )
                }
                Text(
                    text = if (isFa) {
                        "🔵🟠🟢🟣 چهار موتور (Aether، Shroudly، Geph5، VLESS) — Arena خودش بین آن‌ها جابه‌جا می‌شود."
                    } else {
                        "🔵🟠🟢🟣 Four engines (Aether, Shroudly, Geph5, VLESS) — Arena switches between them for you."
                    },
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    text = if (isFa) {
                        "✋ اسکن IP تمیز فقط وقتی شما بخواهید انجام می‌شود — هیچ اسکن پس‌زمینه‌ای در کار نیست."
                    } else {
                        "✋ Clean-IP scanning only runs when you ask for it — no background scans."
                    },
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    text = if (isFa) {
                        "🔒 همهٔ داده‌ها و تنظیمات فقط روی گوشی شما می‌مانند — بدون سرور و بدون لاگ."
                    } else {
                        "🔒 All data and settings stay on your phone — no servers, no logs."
                    },
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        },
        confirmButton = {
            Button(onClick = onStart) { Text(if (isFa) "شروع" else "Get started") }
        },
        dismissButton = {
            Row {
                TextButton(onClick = onTestConnect) {
                    Text(if (isFa) "اتصال آزمایشی" else "Test connection")
                }
            }
        }
    )
}
