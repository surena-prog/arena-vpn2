package com.arena.vpn.ui.screens

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.util.LruCache
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.DoneAll
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.SplitTunnelMode
import com.arena.vpn.ui.InstalledAppItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private object LazyAppIconCache {
    private val cache = object : LruCache<String, ImageBitmap>(110) {}

    fun peek(packageName: String): ImageBitmap? = synchronized(cache) { cache.get(packageName) }

    suspend fun load(context: Context, packageName: String): ImageBitmap? {
        peek(packageName)?.let { return it }
        return withContext(Dispatchers.Default) {
            peek(packageName)?.let { return@withContext it }
            runCatching {
                val drawable = context.packageManager.getApplicationIcon(packageName)
                val bmp = drawableToSmallBitmap(drawable, 72).asImageBitmap()
                synchronized(cache) { cache.put(packageName, bmp) }
                bmp
            }.getOrNull()
        }
    }

    private fun drawableToSmallBitmap(drawable: Drawable, sizePx: Int): Bitmap {
        if (drawable is BitmapDrawable && drawable.bitmap != null) {
            return Bitmap.createScaledBitmap(drawable.bitmap, sizePx, sizePx, true)
        }
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bmp
    }
}

private enum class AppPresetFilter {
    ALL,
    SELECTED,
    DOMESTIC_AND_BANK,
    BROWSERS_AND_SOCIAL
}

private val DOMESTIC_KEYWORDS = listOf(
    "ir.", ".ir.", "shaparak", "snapp", "tapsi", "tap30", "digikala", "divar", "torob",
    "bale", "eitaa", "rubika", "soroush", "igap", "blubank", "sibank", "mellat", "bmi",
    "bpi", "pasargad", "parsian", "saman", "sepah", "tejarat", "saderat", "refah", "resalat",
    "ayandeh", "keshavarzi", "maskan", "ap.app", "asanpardakht", "780", "sekeh", "hamrahbank",
    "myirancell", "mymci", "rightel", "neshan", "balad", "filimo", "namava", "fidibo", "taaghche",
    "bazar", "cafebazaar", "myket", "alibaba.ir"
)

private val BROWSER_SOCIAL_KEYWORDS = listOf(
    "telegram", "messenger", "whatsapp", "instagram", "youtube", "twitter", "com.x.",
    "discord", "signal", "reddit", "linkedin", "spotify", "soundcloud", "tiktok",
    "chrome", "firefox", "mozilla", "brave", "opera", "vivaldi", "emmx", "duckduckgo",
    "openai", "chatgpt", "claude", "perplexity"
)

private fun isDomesticOrBankApp(app: InstalledAppItem): Boolean {
    val pkg = app.packageName.lowercase()
    if (pkg.startsWith("ir.")) return true
    return DOMESTIC_KEYWORDS.any { pkg.contains(it) }
}

private fun isBrowserOrSocialApp(app: InstalledAppItem): Boolean {
    val pkg = app.packageName.lowercase()
    return BROWSER_SOCIAL_KEYWORDS.any { pkg.contains(it) }
}

@Composable
fun SplitTunnelDialog(
    mode: SplitTunnelMode,
    selectedPackages: Set<String>,
    apps: List<InstalledAppItem>,
    loading: Boolean,
    onModeChange: (SplitTunnelMode) -> Unit,
    onTogglePackage: (String) -> Unit,
    onReplaceSelected: (Set<String>) -> Unit = {},
    onDismiss: () -> Unit
) {
    val strings = LocalArenaStrings.current
    val context = LocalContext.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    var presetFilter by remember { mutableStateOf(AppPresetFilter.ALL) }

    val filtered = remember(apps, query, showSystem, selectedPackages, presetFilter) {
        val q = query.trim().lowercase()
        apps.filter { app ->
            val systemOk = showSystem || !app.isSystemApp || app.packageName in selectedPackages
            val queryOk = q.isEmpty() ||
                app.label.lowercase().contains(q) ||
                app.packageName.lowercase().contains(q)
            val presetOk = when (presetFilter) {
                AppPresetFilter.ALL -> true
                AppPresetFilter.SELECTED -> app.packageName in selectedPackages
                AppPresetFilter.DOMESTIC_AND_BANK -> isDomesticOrBankApp(app)
                AppPresetFilter.BROWSERS_AND_SOCIAL -> isBrowserOrSocialApp(app)
            }
            systemOk && queryOk && presetOk
        }.sortedWith(
            compareByDescending<InstalledAppItem> { it.packageName in selectedPackages }
                .thenBy { it.label.lowercase() }
        )
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding(),
            color = MaterialTheme.colorScheme.background
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = strings.splitTunnelTitle,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold
                    )
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Rounded.Close, contentDescription = "Close")
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        SplitTunnelMode.ALL_APPS to strings.splitAllApps,
                        SplitTunnelMode.BYPASS_SELECTED to strings.splitBypassApps,
                        SplitTunnelMode.ONLY_SELECTED to strings.splitOnlySelected
                    ).forEach { (m, label) ->
                        FilterChip(
                            selected = mode == m,
                            onClick = { onModeChange(m) },
                            label = {
                                Text(
                                    label,
                                    style = MaterialTheme.typography.labelSmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        singleLine = true,
                        leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                        placeholder = { Text(strings.searchApps, style = MaterialTheme.typography.bodySmall) },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f)
                    )
                    FilterChip(
                        selected = showSystem,
                        onClick = { showSystem = !showSystem },
                        label = { Text(strings.showSystemApps) }
                    )
                }

                Spacer(modifier = Modifier.height(6.dp))

                // Smart Preset Filters & 1-Tap Actions
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val presetChips = listOf(
                        AppPresetFilter.ALL to (if (isFa) "همه (${apps.size})" else "All (${apps.size})"),
                        AppPresetFilter.SELECTED to (if (isFa) "انتخاب‌شده (${selectedPackages.size})" else "Selected (${selectedPackages.size})"),
                        AppPresetFilter.DOMESTIC_AND_BANK to (if (isFa) "داخلی و بانکی" else "Domestic & Banks"),
                        AppPresetFilter.BROWSERS_AND_SOCIAL to (if (isFa) "مرورگر و پیام‌رسان" else "Browsers & Social")
                    )
                    presetChips.forEach { (f, title) ->
                        FilterChip(
                            selected = presetFilter == f,
                            onClick = { presetFilter = f },
                            label = { Text(title, style = MaterialTheme.typography.labelSmall) }
                        )
                    }

                    if (mode != SplitTunnelMode.ALL_APPS) {
                        AssistChip(
                            onClick = {
                                val domesticSet = apps
                                    .filter { !it.isSystemApp && isDomesticOrBankApp(it) }
                                    .map { it.packageName }
                                    .toSet()
                                onReplaceSelected(selectedPackages + domesticSet)
                            },
                            leadingIcon = {
                                Icon(Icons.Rounded.DoneAll, contentDescription = null, modifier = Modifier.size(16.dp))
                            },
                            label = {
                                Text(
                                    if (isFa) "+ همه داخلی‌ها" else "+ Domestic Apps",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        )
                        if (selectedPackages.isNotEmpty()) {
                            AssistChip(
                                onClick = { onReplaceSelected(emptySet()) },
                                leadingIcon = {
                                    Icon(Icons.Rounded.DeleteSweep, contentDescription = null, modifier = Modifier.size(16.dp))
                                },
                                label = {
                                    Text(
                                        if (isFa) "پاک کردن" else "Clear",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                if (loading) {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator()
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        items(filtered, key = { it.packageName }) { app ->
                            val checked = app.packageName in selectedPackages
                            val iconBitmap by produceState<ImageBitmap?>(
                                initialValue = LazyAppIconCache.peek(app.packageName),
                                key1 = app.packageName
                            ) {
                                if (value == null) {
                                    value = LazyAppIconCache.load(context, app.packageName)
                                }
                            }

                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.85f))
                                    .clickable(enabled = mode != SplitTunnelMode.ALL_APPS) {
                                        onTogglePackage(app.packageName)
                                    }
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                val bmp = iconBitmap
                                if (bmp != null) {
                                    Image(
                                        bitmap = bmp,
                                        contentDescription = null,
                                        modifier = Modifier
                                            .size(36.dp)
                                            .clip(RoundedCornerShape(8.dp))
                                    )
                                } else {
                                    Icon(
                                        imageVector = Icons.Rounded.Android,
                                        contentDescription = null,
                                        modifier = Modifier.size(36.dp)
                                    )
                                }
                                Spacer(modifier = Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = app.label,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = app.packageName,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Checkbox(
                                    checked = checked,
                                    enabled = mode != SplitTunnelMode.ALL_APPS,
                                    onCheckedChange = { onTogglePackage(app.packageName) }
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
