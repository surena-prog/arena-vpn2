package com.arena.vpn.widget

import android.app.Activity
import android.appwidget.AppWidgetManager
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.ui.theme.ArenaTheme

class ArenaWidgetConfigActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val widgetId = intent?.extras?.getInt(
            AppWidgetManager.EXTRA_APPWIDGET_ID,
            AppWidgetManager.INVALID_APPWIDGET_ID
        ) ?: AppWidgetManager.INVALID_APPWIDGET_ID

        if (widgetId == AppWidgetManager.INVALID_APPWIDGET_ID) {
            finish()
            return
        }

        // Default cancel result if user backs out
        setResult(Activity.RESULT_CANCELED, Intent().putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, widgetId))

        val initialStore = ArenaRepository.loadStore(this)

        setContent {
            var opacity by remember { mutableFloatStateOf(initialStore.settings.widgetOpacityPercent.toFloat()) }
            var showCountry by remember { mutableStateOf(initialStore.settings.widgetShowIpAndCountry) }
            var selectedProfileId by remember {
                mutableStateOf(initialStore.settings.widgetProfileOverrides[widgetId] ?: "")
            }
            val isFa = initialStore.settings.language == AppLanguage.PERSIAN

            ArenaTheme(
                themeMode = initialStore.settings.themeMode,
                accentPalette = initialStore.settings.accentPalette,
                language = initialStore.settings.language
            ) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .systemBarsPadding()
                            .padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        Text(
                            text = if (isFa) "شخصی‌سازی ویجت Arena" else "Customize Arena Widget",
                            style = MaterialTheme.typography.headlineSmall,
                            fontWeight = FontWeight.Bold
                        )

                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                            ),
                            shape = RoundedCornerShape(18.dp)
                        ) {
                            Column(modifier = Modifier.padding(16.dp)) {
                                Text(
                                    text = if (isFa) "شفافیت پس‌زمینه: ${opacity.toInt()}%" else "Panel Opacity: ${opacity.toInt()}%",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Slider(
                                    value = opacity,
                                    onValueChange = { opacity = it },
                                    valueRange = 45f..100f
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = if (isFa) "نمایش کشور خروج و پینگ روی ویجت" else "Show Exit Country & Ping",
                                        style = MaterialTheme.typography.bodyMedium
                                    )
                                    Switch(
                                        checked = showCountry,
                                        onCheckedChange = { showCountry = it }
                                    )
                                }
                            }
                        }

                        Text(
                            text = if (isFa) "پروفایل متصل به این ویجت:" else "Pinned Profile:",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )

                        LazyColumn(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            item {
                                val selected = selectedProfileId.isEmpty()
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(14.dp))
                                        .background(
                                            if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.2f)
                                            else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f)
                                        )
                                        .clickable { selectedProfileId = "" }
                                        .padding(14.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = if (isFa) "همگام با پروفایل فعال برنامه (پیشنهادی)" else "Follow Active App Profile",
                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal
                                    )
                                    RadioButton(selected = selected, onClick = { selectedProfileId = "" })
                                }
                            }

                            items(initialStore.profiles, key = { it.id }) { prof ->
                                val selected = selectedProfileId == prof.id
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(14.dp))
                                        .background(
                                            if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.2f)
                                            else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f)
                                        )
                                        .clickable { selectedProfileId = prof.id }
                                        .padding(14.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(prof.name, fontWeight = FontWeight.SemiBold)
                                        Text(
                                            prof.summaryBadge(),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = Color(0xFF94A3B8)
                                        )
                                    }
                                    RadioButton(selected = selected, onClick = { selectedProfileId = prof.id })
                                }
                            }
                        }

                        Button(
                            onClick = {
                                val latest = ArenaRepository.loadStore(this@ArenaWidgetConfigActivity)
                                val updatedMap = latest.settings.widgetProfileOverrides.toMutableMap()
                                if (selectedProfileId.isEmpty()) {
                                    updatedMap.remove(widgetId)
                                } else {
                                    updatedMap[widgetId] = selectedProfileId
                                }
                                ArenaRepository.saveStore(
                                    this@ArenaWidgetConfigActivity,
                                    latest.copy(
                                        settings = latest.settings.copy(
                                            widgetOpacityPercent = opacity.toInt(),
                                            widgetShowIpAndCountry = showCountry,
                                            widgetProfileOverrides = updatedMap
                                        )
                                    ),
                                    previous = latest
                                )
                                val mgr = AppWidgetManager.getInstance(this@ArenaWidgetConfigActivity)
                                ArenaControlWidgetProvider.renderWidget(this@ArenaWidgetConfigActivity, mgr, widgetId)
                                setResult(
                                    Activity.RESULT_OK,
                                    Intent().putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, widgetId)
                                )
                                finish()
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(52.dp),
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Text(
                                text = if (isFa) "ذخیره و افزودن ویجت" else "Save Widget",
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
            }
        }
    }
}
