package com.arena.vpn.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.core.ArenaNative
import com.arena.vpn.geph.GephRelaySession
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.model.*
import com.arena.vpn.ui.theme.LocalAuraColors
import com.arena.vpn.util.FormatUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

@Composable
fun ProfileEditorScreen(
    isCreateMode: Boolean,
    initialProfile: ArenaProfile,
    developerOptionsEnabled: Boolean = false,
    ztSessionId: Long,
    ztBusy: Boolean,
    ztTokenEvents: SharedFlow<String>,
    onPreviewCli: (ArenaProfile) -> String,
    onRequestZtCode: (String, String) -> Unit,
    onSubmitZtCode: (String) -> Unit,
    onSave: (profile: ArenaProfile, activateAfterSave: Boolean) -> Unit,
    onCancel: () -> Unit
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val clipboard = LocalClipboardManager.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    val baseline = remember(initialProfile.id, isCreateMode) {
        if (isCreateMode) {
            initialProfile.copy(
                id = UUID.randomUUID().toString(),
                name = initialProfile.name
            )
        } else {
            initialProfile
        }
    }

    var draft by remember(baseline.id) { mutableStateOf(baseline) }
    var activateOnSave by remember(baseline.id) { mutableStateOf(true) }
    var selectedTab by remember { mutableIntStateOf(0) }
    var showUnsavedDialog by remember { mutableStateOf(false) }
    var showCliDialog by remember { mutableStateOf(false) }
    var otpCodeInput by remember { mutableStateOf("") }

    val hasChanges = draft != baseline

    LaunchedEffect(Unit) {
        ztTokenEvents.collect { token ->
            if (token.isNotBlank()) {
                draft = draft.copy(
                    ztEnabled = true,
                    ztAuthMode = ZeroTrustAuthMode.TOKEN,
                    ztAccessToken = token
                )
            }
        }
    }

    val handleDismissAttempt: () -> Unit = {
        if (hasChanges) {
            showUnsavedDialog = true
        } else {
            onCancel()
        }
    }

    BackHandler(onBack = handleDismissAttempt)

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        Scaffold(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding(),
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.96f))
                ) {
                    // Editor Header Row
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        IconButton(onClick = handleDismissAttempt) {
                            Icon(
                                imageVector = Icons.Rounded.Close,
                                contentDescription = strings.cancelAction
                            )
                        }

                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (isCreateMode) strings.editorCreateTitle else strings.editorEditTitle,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = draft.summaryBadge(),
                                style = MaterialTheme.typography.labelSmall,
                                color = aura.primary,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        IconButton(onClick = { showCliDialog = true }) {
                            Icon(
                                imageVector = Icons.Rounded.Code,
                                contentDescription = strings.showCliCommand,
                                tint = aura.primary
                            )
                        }

                        Button(
                            onClick = { onSave(draft, activateOnSave) },
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = null,
                                modifier = Modifier.size(17.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (isFa) "ذخیره" else "Save",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }

                    // 4-Tab Pill Bar
                    val editorTabs = listOf(
                        Triple(0, strings.editorTabProtocol, Icons.Rounded.Hub),
                        Triple(1, strings.editorTabAntiDpi, Icons.Rounded.Shield),
                        Triple(2, strings.editorTabChains, Icons.Rounded.Layers),
                        Triple(3, strings.editorTabRoutingZt, Icons.AutoMirrored.Rounded.AltRoute)
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(start = 12.dp, end = 12.dp, bottom = 10.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        editorTabs.forEach { (idx, title, icon) ->
                            val selected = selectedTab == idx
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (selected) {
                                    aura.primary.copy(alpha = 0.20f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                                },
                                border = BorderStroke(
                                    width = 1.dp,
                                    color = if (selected) aura.primary else Color.Transparent
                                ),
                                modifier = Modifier.clickable { selectedTab = idx }
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Icon(
                                        imageVector = icon,
                                        contentDescription = null,
                                        tint = if (selected) aura.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Text(
                                        text = title,
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                        color = if (selected) aura.primary else MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
                }
            },
            bottomBar = {
                Surface(
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.96f),
                    tonalElevation = 3.dp
                ) {
                    Column {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            OutlinedButton(
                                onClick = handleDismissAttempt,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(strings.cancelAction)
                            }
                            Button(
                                onClick = { onSave(draft, activateOnSave) },
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.weight(1.6f)
                            ) {
                                Icon(Icons.Rounded.Save, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(strings.saveAction, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }
        ) { innerPadding ->
            AnimatedContent(
                targetState = selectedTab,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
                label = "profileEditorTabContent"
            ) { tab ->
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    when (tab) {
                        0 -> EditorProtocolAndHopsTab(
                            isCreateMode = isCreateMode,
                            draft = draft,
                            activateOnSave = activateOnSave,
                            onActivateOnSaveChange = { activateOnSave = it },
                            onUpdate = { fn -> draft = fn(draft) }
                        )

                        1 -> EditorAntiDpiAndTlsTab(
                            draft = draft,
                            developerOptionsEnabled = developerOptionsEnabled,
                            onUpdate = { fn -> draft = fn(draft) }
                        )

                        2 -> EditorTorAndPsiphonTab(
                            draft = draft,
                            developerOptionsEnabled = developerOptionsEnabled,
                            onUpdate = { fn -> draft = fn(draft) }
                        )

                        else -> EditorRoutingAndZeroTrustTab(
                            draft = draft,
                            developerOptionsEnabled = developerOptionsEnabled,
                            ztSessionId = ztSessionId,
                            ztBusy = ztBusy,
                            otpCodeInput = otpCodeInput,
                            onOtpCodeChange = { otpCodeInput = it },
                            onRequestZtCode = onRequestZtCode,
                            onSubmitZtCode = onSubmitZtCode,
                            onUpdate = { fn -> draft = fn(draft) }
                        )
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                }
            }
        }
    }

    if (showUnsavedDialog) {
        AlertDialog(
            onDismissRequest = { showUnsavedDialog = false },
            title = { Text(strings.unsavedTitle, fontWeight = FontWeight.Bold) },
            text = { Text(strings.unsavedMessage) },
            confirmButton = {
                Button(
                    onClick = {
                        showUnsavedDialog = false
                        onSave(draft, activateOnSave)
                    }
                ) {
                    Text(strings.saveAction)
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    TextButton(onClick = { showUnsavedDialog = false }) {
                        Text(strings.keepEditingAction)
                    }
                    TextButton(
                        onClick = {
                            showUnsavedDialog = false
                            onCancel()
                        }
                    ) {
                        Text(strings.discardAction, color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        )
    }

    if (showCliDialog) {
        val portableCli = remember(draft) { AetherCommandBuilder.exportPortableCliCommand(draft) }
        val shareUri = remember(draft) { AetherCommandBuilder.exportProfileUri(draft) }
        val fullRuntimeCli = remember(draft) { onPreviewCli(draft) }
        var pasteCliInput by remember { mutableStateOf("") }
        var showFullRuntimeFlags by remember { mutableStateOf(false) }

        AlertDialog(
            onDismissRequest = { showCliDialog = false },
            title = { Text(strings.showCliCommand, fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = if (isFa) "دستور قابل‌حمل CLI و لینک اشتراک aether://:"
                        else "Portable CLI Command & aether:// Share URI:",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = Color(0xFF050811),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(
                                    text = if (showFullRuntimeFlags) fullRuntimeCli else portableCli,
                                    color = Color(0xFF38BDF8),
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                HorizontalDivider(color = Color.White.copy(alpha = 0.12f))
                                Spacer(modifier = Modifier.height(8.dp))
                                Text(
                                    text = shareUri,
                                    color = Color(0xFF34D399),
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        TextButton(onClick = { showFullRuntimeFlags = !showFullRuntimeFlags }) {
                            Text(
                                if (showFullRuntimeFlags) {
                                    if (isFa) "نمایش دستور خلاصه" else "Show Portable CLI"
                                } else {
                                    if (isFa) "نمایش پرچم‌های کامل اندروید" else "Show Full Runtime Flags"
                                },
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                        TextButton(
                            onClick = {
                                clipboard.setText(AnnotatedString(shareUri))
                                showCliDialog = false
                            }
                        ) {
                            Text("Copy aether://", style = MaterialTheme.typography.labelSmall)
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
                    Text(
                        text = if (isFa) "پر کردن تنظیمات این پروفایل از دستور CLI یا لینک aether://:"
                        else "Populate this editor from a CLI command or aether:// link:",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        OutlinedTextField(
                            value = pasteCliInput,
                            onValueChange = { pasteCliInput = it },
                            minLines = 2,
                            maxLines = 4,
                            placeholder = {
                                Text(
                                    text = "aether --protocol wg --scan balanced --ip v4 --peer 162.159.195.11:946 --quick-reconnect",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp
                                )
                            },
                            textStyle = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.5.sp
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    if (pasteCliInput.isNotBlank()) {
                        val parsedCandidate = remember(pasteCliInput) {
                            AetherCommandBuilder.importProfileText(pasteCliInput, draft.name).getOrNull()
                        }
                        Button(
                            enabled = parsedCandidate != null,
                            onClick = {
                                parsedCandidate?.let { imported ->
                                    draft = imported.copy(
                                        id = draft.id,
                                        name = draft.name.ifBlank { imported.name }
                                    )
                                    showCliDialog = false
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text(
                                if (isFa) "اعمال دستور روی پروفایل فعلی"
                                else "Apply Command to Current Profile"
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        clipboard.setText(
                            AnnotatedString(if (showFullRuntimeFlags) fullRuntimeCli else portableCli)
                        )
                        showCliDialog = false
                    }
                ) {
                    Text(if (isFa) "کپی دستور CLI" else "Copy CLI")
                }
            },
            dismissButton = {
                TextButton(onClick = { showCliDialog = false }) {
                    Text("OK")
                }
            }
        )
    }
}

@Composable
private fun EditorProtocolAndHopsTab(
    isCreateMode: Boolean,
    draft: ArenaProfile,
    activateOnSave: Boolean,
    onActivateOnSaveChange: (Boolean) -> Unit,
    onUpdate: ((ArenaProfile) -> ArenaProfile) -> Unit
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    EditorSectionCard(
        title = if (isFa) "مشخصات پایه پروفایل" else "Profile Identity",
        icon = Icons.Rounded.Badge
    ) {
        OutlinedTextField(
            value = draft.name,
            onValueChange = { v -> onUpdate { it.copy(name = v) } },
            singleLine = true,
            label = { Text(if (isFa) "نام پروفایل (دلخواه)" else "Profile Name") },
            placeholder = {
                Text(
                    if (isFa) "مثلاً: همراه اول MASQUE یا سرور آلمان" else "e.g. Custom MASQUE H2 or DE Exit"
                )
            },
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth()
        )

        if (isCreateMode) {
            EditorSwitchRow(
                title = strings.activateOnSave,
                checked = activateOnSave,
                onCheckedChange = onActivateOnSaveChange
            )

            Text(
                text = strings.starterTemplatesLabel,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            EditorChipRow {
                manualTemplates(isFa).forEach { (label, seed) ->
                    AssistChip(
                        onClick = {
                            onUpdate { cur ->
                                seed.copy(
                                    id = cur.id,
                                    name = cur.name.ifBlank { label }
                                )
                            }
                        },
                        label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }
        }
    }

    EditorSectionCard(
        title = strings.secProtocolHops,
        icon = Icons.Rounded.Hub
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            AetherProtocol.entries.forEach { proto ->
                val selected = draft.protocol == proto
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = if (selected) {
                        aura.primary.copy(alpha = 0.14f)
                    } else {
                        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f)
                    },
                    border = BorderStroke(
                        width = if (selected) 1.5.dp else 1.dp,
                        color = if (selected) aura.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onUpdate { it.copy(protocol = proto) } }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = selected,
                            onClick = { onUpdate { it.copy(protocol = proto) } }
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = proto.shortTitle,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = protocolDescription(proto, isFa),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = aura.primary.copy(alpha = 0.18f)
                        ) {
                            Text(
                                text = proto.badge,
                                style = MaterialTheme.typography.labelSmall,
                                color = aura.primary,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
                    }
                }
            }
        }

        if (draft.protocol == AetherProtocol.GOOL || draft.protocol == AetherProtocol.MASQUE_IN_MASQUE) {
            EditorSwitchRow(
                title = if (isFa) "حامل HTTP/2 (TCP) به جای HTTP/3 (QUIC)" else "Use HTTP/2 (TCP) Carrier instead of HTTP/3",
                checked = draft.masqueUseH2ForMultiHop,
                onCheckedChange = { v -> onUpdate { it.copy(masqueUseH2ForMultiHop = v) } }
            )
        }

        if (draft.protocol.isMasqueBased && draft.protocol != AetherProtocol.MASQUE_H2 && !draft.masqueUseH2ForMultiHop) {
            EditorSwitchRow(
                title = if (isFa) "بسته بازگشایی QUIC v2 (عبور از فیلترینگ QUIC v1)" else "Send QUIC v2 Opener Packet (bypass QUIC v1 block)",
                checked = draft.quicV2Opener,
                onCheckedChange = { v -> onUpdate { it.copy(quicV2Opener = v) } }
            )
        }

        if (!draft.protocol.usesStandaloneOverlay) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
            Text(
                text = if (isFa) "گیت‌وی و هاپ‌های دستی (خالی = اسکن خودکار تمیز)" else "Manual Endpoints & Multi-Hop Peers (blank = auto scan)",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold
            )

            when (draft.protocol) {
                AetherProtocol.GOOL -> {
                    EditorMonoField(
                        value = draft.resolvedOuterHop(),
                        onValueChange = { v ->
                            onUpdate { it.copy(customPeer = v, wiwOuterPeer = "") }
                        },
                        label = if (isFa) {
                            "گیت‌وی هاپ بیرونی Gool (outer ip:port)"
                        } else {
                            "Gool Outer Hop (outer ip:port)"
                        },
                        placeholder = "162.159.198.183:443"
                    )
                    EditorMonoField(
                        value = draft.resolvedInnerHop(),
                        onValueChange = { v ->
                            onUpdate { it.copy(goolInnerPeer = v, wiwInnerPeer = "") }
                        },
                        label = if (isFa) {
                            "گیت‌وی هاپ داخلی Gool (inner ip:port)"
                        } else {
                            "Gool Inner Hop (inner ip:port)"
                        },
                        placeholder = "162.159.192.149:2408"
                    )
                }

                AetherProtocol.GOOL_CLASSIC -> {
                    EditorMonoField(
                        value = draft.resolvedOuterHop(),
                        onValueChange = { v ->
                            onUpdate { it.copy(wiwOuterPeer = v, customPeer = "") }
                        },
                        label = if (isFa) {
                            "هاپ بیرونی Gool (--wiw-outer ip:port)"
                        } else {
                            "Outer Hop (--wiw-outer ip:port)"
                        },
                        placeholder = "188.114.98.137:890"
                    )
                    EditorMonoField(
                        value = draft.resolvedInnerHop(),
                        onValueChange = { v ->
                            onUpdate { it.copy(wiwInnerPeer = v, goolInnerPeer = "") }
                        },
                        label = if (isFa) {
                            "هاپ داخلی Gool (--wiw-inner ip:port)"
                        } else {
                            "Inner Hop (--wiw-inner ip:port)"
                        },
                        placeholder = "162.159.192.149:859"
                    )
                }

                AetherProtocol.MASQUE_IN_MASQUE -> {
                    EditorMonoField(
                        value = draft.resolvedOuterHop(),
                        onValueChange = { v ->
                            onUpdate { it.copy(mimOuterPeer = v, customPeer = "") }
                        },
                        label = if (isFa) {
                            "هاپ بیرونی MiM (--mim-outer ip:port)"
                        } else {
                            "MiM Outer Hop (--mim-outer ip:port)"
                        },
                        placeholder = "162.159.198.1:443"
                    )
                    EditorMonoField(
                        value = draft.resolvedInnerHop(),
                        onValueChange = { v ->
                            onUpdate { it.copy(mimInnerPeer = v) }
                        },
                        label = if (isFa) {
                            "هاپ داخلی MiM (--mim-inner ip:port)"
                        } else {
                            "MiM Inner Hop (--mim-inner ip:port)"
                        },
                        placeholder = "162.159.197.2:443"
                    )
                }

                else -> {
                    EditorMonoField(
                        value = draft.customPeer,
                        onValueChange = { v -> onUpdate { it.copy(customPeer = v) } },
                        label = if (isFa) "گیت‌وی ذخیره‌شده / دستی (--peer ip:port)" else "Saved / Manual Gateway (--peer ip:port)",
                        placeholder = "162.159.195.11:946"
                    )
                }
            }

            EditorSwitchRow(
                title = if (isFa) {
                    "قفل روی همین گیت‌وی‌ها (خاموش = در صورت قطعی، اسکن خودکار و جایگزینی آی‌پی‌های جدید)"
                } else {
                    "Pin Fixed Gateway(s) Only (Off = auto-rescan & update hops if unreachable)"
                },
                checked = draft.lockPeerNoRescan,
                onCheckedChange = { v -> onUpdate { it.copy(lockPeerNoRescan = v) } }
            )

            EditorMonoField(
                value = draft.extraCliFlags,
                onValueChange = { v -> onUpdate { it.copy(extraCliFlags = v) } },
                label = if (isFa) "پرچم‌های سفارشی اضافی CLI (اختیاری)" else "Extra Raw CLI Flags (Optional)",
                placeholder = "--stats-secs 5"
            )

            if ((draft.protocol == AetherProtocol.MASQUE_H2 || draft.masqueUseH2ForMultiHop) &&
                !draft.usesWiwClassicEngine()
            ) {
                EditorMonoField(
                    value = draft.h2Peer,
                    onValueChange = { v -> onUpdate { it.copy(h2Peer = v) } },
                    label = if (isFa) "گیت‌وی اختصاصی HTTP/2 (--h2-peer)" else "HTTP/2 Peer Override (--h2-peer)",
                    placeholder = "162.159.197.1:443"
                )
            }

            if (draft.protocol == AetherProtocol.WIREGUARD) {
                EditorMonoField(
                    value = draft.wgPeer,
                    onValueChange = { v -> onUpdate { it.copy(wgPeer = v) } },
                    label = if (isFa) "گیت‌وی اختصاصی WireGuard (--wg-peer)" else "WireGuard Endpoint (--wg-peer)",
                    placeholder = "162.159.192.1:2408"
                )
            }
        }
    }

    if (!draft.protocol.usesStandaloneOverlay) {
        EditorSectionCard(
            title = if (isFa) "اسکنر گیت‌وی، پشته IP و زمان‌بندی" else "Edge Scanner, IP Stack & Timeouts",
            icon = Icons.Rounded.Radar
        ) {
            Text(
                text = if (isFa) "حالت اسکن گیت‌وی (--scan)" else "Gateway Scan Mode (--scan)",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                ScanMode.entries.forEach { sm ->
                    FilterChip(
                        selected = draft.scanMode == sm,
                        onClick = { onUpdate { it.copy(scanMode = sm) } },
                        label = { Text(sm.flagValue) }
                    )
                }
            }

            Text(
                text = if (isFa) "نسخه پروتکل IP" else "IP Stack Selection",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                listOf(
                    IpStackMode.AUTO to (if (isFa) "هوشمند (Auto)" else "Auto-Sense"),
                    IpStackMode.IPV4 to "IPv4 (-4)",
                    IpStackMode.IPV6 to "IPv6 (-6)",
                    IpStackMode.DUAL to "Dual (--dual)"
                ).forEach { (ipm, lbl) ->
                    FilterChip(
                        selected = draft.ipStack == ipm,
                        onClick = { onUpdate { it.copy(ipStack = ipm) } },
                        label = { Text(lbl) }
                    )
                }
            }
            if (draft.ipStack == IpStackMode.AUTO) {
                Text(
                    text = if (isFa) {
                        "برخلاف Dual ثابت، حالت هوشمند بر اساس سنسور شبکه به‌طور پویا بین -4 (فقط IPv4/ضد IPv6 شبحی)، -6 (فقط IPv6/اختلال IPv4) و --dual (دوگانه سالم) انتخاب می‌کند."
                    } else {
                        "Unlike static Dual, Auto-Sense dynamically picks -4 (IPv4/Phantom-V6), -6 (IPv6/degraded IPv4), or --dual (healthy dual-stack) per live wire sense."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            EditorSwitchRow(
                title = if (isFa) "اتصال سریع به آخرین گیت‌وی سالم (--quick-reconnect)" else "Quick Reconnect Cached Gateway",
                checked = draft.quickReconnect,
                onCheckedChange = { v -> onUpdate { it.copy(quickReconnect = v) } }
            )

            EditorSwitchRow(
                title = if (isFa) "رد کردن بررسی عبور داده (--no-data-check)" else "Skip End-to-End Data Check (--no-data-check)",
                checked = draft.skipDataCheck,
                onCheckedChange = { v -> onUpdate { it.copy(skipDataCheck = v) } }
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorIntField(
                    value = draft.wgKeepaliveSecs,
                    onValueChange = { n -> onUpdate { it.copy(wgKeepaliveSecs = n) } },
                    label = "Keepalive(s)",
                    modifier = Modifier.weight(1f)
                )
                EditorIntField(
                    value = draft.startupSecs,
                    onValueChange = { n -> onUpdate { it.copy(startupSecs = n) } },
                    label = "Startup(s)",
                    modifier = Modifier.weight(1f)
                )
                EditorIntField(
                    value = draft.validateSecs,
                    onValueChange = { n -> onUpdate { it.copy(validateSecs = n) } },
                    label = "Validate(s)",
                    modifier = Modifier.weight(1f)
                )
                EditorIntField(
                    value = draft.reconnectSecs,
                    onValueChange = { n -> onUpdate { it.copy(reconnectSecs = n) } },
                    label = "Reconnect(s)",
                    modifier = Modifier.weight(1f)
                )
            }
            EditorSwitchRow(
                title = if (isFa) "تک‌تلاش سخت‌گیرانه بدون تکرار پروفایل (--no-profile-retry)" else "Disable Internal Profile Retry (--no-profile-retry)",
                checked = draft.noProfileRetry,
                onCheckedChange = { v -> onUpdate { it.copy(noProfileRetry = v) } }
            )
        }
    }
}

@Composable
private fun EditorAntiDpiAndTlsTab(
    draft: ArenaProfile,
    developerOptionsEnabled: Boolean,
    onUpdate: ((ArenaProfile) -> ArenaProfile) -> Unit
) {
    val strings = LocalArenaStrings.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    EditorSectionCard(
        title = if (isFa) "سپر پیش‌مرگ ضد-DPI شرادلی (Shroudly C11 Front-End)" else "Shroudly C11 Anti-DPI Front-End",
        icon = Icons.Rounded.Security
    ) {
        EditorSwitchRow(
            title = if (isFa) {
                "عبور اتصال این پروفایل از موتور C11 شرادلی و DoH چندمسیره"
            } else {
                "Route This Profile Through Shroudly C11 Anti-DPI & 14x Multi-Race DoH"
            },
            checked = draft.useShroudlyFrontEnd,
            onCheckedChange = { v -> onUpdate { it.copy(useShroudlyFrontEnd = v) } }
        )
        Text(
            text = if (isFa) {
                "ابتدا هندشیک TLS/SNI با موتور C11 شرادلی تکه و نامرتب (split/disorder) می‌شود تا از فیلترینگ DPI عبور کند، سپس تونل این پروفایل آی‌پی خروج شما را تغییر می‌دهد."
            } else {
                "Desynchronizes outer carrier TLS/SNI handshakes via Shroudly's C11 engine + 14x DoH before entering this profile's IP-changing tunnel."
            },
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        AnimatedVisibility(visible = draft.useShroudlyFrontEnd) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = if (isFa) "استراتژی تکه‌سازی SNI در سپر شرادلی:" else "Shroudly Front-End DPI Strategy:",
                    style = MaterialTheme.typography.labelLarge
                )
                EditorChipRow {
                    ShroudlyStrategyPreset.entries.forEach { preset ->
                        FilterChip(
                            selected = draft.shroudlyProfileStrategy == preset,
                            onClick = { onUpdate { it.copy(shroudlyProfileStrategy = preset) } },
                            label = { Text(preset.badge) }
                        )
                    }
                }
            }
        }
    }

    // Wave 1: Advanced — only in Developer Options
    if (developerOptionsEnabled) {
        EditorSectionCard(
            title = if (isFa) "مبهم‌سازی Noize و فرگمنت ClientHello" else "Anti-DPI Noize & TLS Fragmentation",
            icon = Icons.Rounded.Shield
        ) {
            Text(
                text = if (isFa) "پروفایل مبهم‌سازی بسته (--noize)" else "Packet Obfuscation Profile (--noize)",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                NoizeProfile.entries.forEach { np ->
                    FilterChip(
                        selected = draft.noizeProfile == np,
                        onClick = { onUpdate { it.copy(noizeProfile = np) } },
                        label = { Text(np.cliValue ?: "auto") }
                    )
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

            EditorSwitchRow(
                title = if (isFa) "تکه‌تکه کردن TLS ClientHello (--fragment روی H2 و API)" else "TLS ClientHello Fragmentation (--fragment)",
                checked = draft.fragmentEnabled,
                onCheckedChange = { v -> onUpdate { it.copy(fragmentEnabled = v) } }
            )

            AnimatedVisibility(visible = draft.fragmentEnabled) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    EditorMonoField(
                        value = draft.fragmentSize,
                        onValueChange = { v -> onUpdate { it.copy(fragmentSize = v) } },
                        label = "--fragment-size (bytes)",
                        placeholder = "8-16",
                        modifier = Modifier.weight(1f)
                    )
                    EditorMonoField(
                        value = draft.fragmentDelay,
                        onValueChange = { v -> onUpdate { it.copy(fragmentDelay = v) } },
                        label = "--fragment-delay (ms)",
                        placeholder = "2-10",
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }

    EditorSectionCard(
        title = strings.secTlsEch,
        icon = Icons.Rounded.EnhancedEncryption
    ) {
        EditorMonoField(
            value = draft.masqueSni,
            onValueChange = { v -> onUpdate { it.copy(masqueSni = v) } },
            label = if (isFa) "نام سرور TLS در MASQUE (--masque-sni)" else "MASQUE ClientHello SNI (--masque-sni)",
            placeholder = "www.cloudflare.com"
        )
        EditorChipRow {
            listOf(
                "" to "Default (www.cloudflare.com)",
                "consumer-masque.cloudflareclient.com" to "Official WARP SNI"
            ).forEach { (sni, lbl) ->
                AssistChip(
                    onClick = { onUpdate { it.copy(masqueSni = sni) } },
                    label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                )
            }
        }

        EditorSwitchRow(
            title = if (isFa) "سنجش پین گواهی گیت‌وی MASQUE (--tls-verify)" else "Verify MASQUE Certificate Pin (--tls-verify)",
            checked = draft.tlsVerify,
            onCheckedChange = { v -> onUpdate { it.copy(tlsVerify = v) } }
        )

        if (!draft.tlsVerify) {
            Text(
                text = if (isFa) "هشدار: بدون تأیید پین، هویت گیت‌وی MASQUE احراز نمی‌شود و خطر واسطه وجود دارد. این گزینه TLS سایر مسیرها را تأیید نمی‌کند."
                else "Warning: without pin verification the MASQUE gateway is not authenticated and may be intercepted. This option does not verify TLS on other paths.",
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall
            )
        }

        Text(
            text = "Encrypted Client Hello (ECH)",
            style = MaterialTheme.typography.labelLarge
        )
        EditorChipRow {
            listOf(
                EchMode.OFF to "Off",
                EchMode.AUTO to "Auto DoH/DNS (--ech auto)",
                EchMode.CUSTOM_BASE64 to "Custom Base64"
            ).forEach { (em, lbl) ->
                FilterChip(
                    selected = draft.echMode == em,
                    onClick = { onUpdate { it.copy(echMode = em) } },
                    label = { Text(lbl) }
                )
            }
        }

        if (draft.echMode == EchMode.AUTO) {
            EditorMonoField(
                value = draft.echDns,
                onValueChange = { v -> onUpdate { it.copy(echDns = v) } },
                label = "ECH Resolver (--ech-dns)",
                placeholder = "https://cloudflare-dns.com/dns-query@address=1.1.1.1"
            )
            EditorMonoField(
                value = draft.echDomain,
                onValueChange = { v -> onUpdate { it.copy(echDomain = v) } },
                label = "ECH Public Domain (--ech-domain)",
                placeholder = "cloudflare-ech.com"
            )
        } else if (draft.echMode == EchMode.CUSTOM_BASE64) {
            EditorMonoField(
                value = draft.echCustomBase64,
                onValueChange = { v -> onUpdate { it.copy(echCustomBase64 = v) } },
                label = "ECHConfigList Base64",
                placeholder = "AEX+DQBB..."
            )
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

        Text(
            text = if (isFa) "الگوی اثرانگشت BoringSSL TLS" else "BoringSSL TLS Fingerprint Preset",
            style = MaterialTheme.typography.labelLarge
        )
        EditorChipRow {
            listOf(
                TlsFingerprintPreset.CHROME_DEFAULT to "Chrome Default",
                TlsFingerprintPreset.POST_QUANTUM to "Post-Quantum ML-KEM",
                TlsFingerprintPreset.FIREFOX_LIKE to "Firefox Style",
                TlsFingerprintPreset.CUSTOM to "Custom Granular"
            ).forEach { (tp, lbl) ->
                FilterChip(
                    selected = draft.tlsPreset == tp,
                    onClick = { onUpdate { it.copy(tlsPreset = tp) } },
                    label = { Text(lbl) }
                )
            }
        }

        AnimatedVisibility(visible = draft.tlsPreset == TlsFingerprintPreset.CUSTOM) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorMonoField(
                    value = draft.tls13Ciphers,
                    onValueChange = { v -> onUpdate { it.copy(tls13Ciphers = v) } },
                    label = "--tls13-ciphers",
                    placeholder = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"
                )
                EditorMonoField(
                    value = draft.tls12Ciphers,
                    onValueChange = { v -> onUpdate { it.copy(tls12Ciphers = v) } },
                    label = "--tls-ciphers",
                    placeholder = "ECDHE-ECDSA-AES128-GCM-SHA256:..."
                )
                EditorMonoField(
                    value = draft.tlsGroups,
                    onValueChange = { v -> onUpdate { it.copy(tlsGroups = v) } },
                    label = "--tls-groups",
                    placeholder = "X25519MLKEM768:X25519:P-256:P-384"
                )
                EditorMonoField(
                    value = draft.tlsKeyShares,
                    onValueChange = { v -> onUpdate { it.copy(tlsKeyShares = v) } },
                    label = "--tls-key-shares",
                    placeholder = "X25519MLKEM768:X25519"
                )
                EditorMonoField(
                    value = draft.tlsSigAlgs,
                    onValueChange = { v -> onUpdate { it.copy(tlsSigAlgs = v) } },
                    label = "--tls-sigalgs",
                    placeholder = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256"
                )
                EditorMonoField(
                    value = draft.tlsTrustAnchors,
                    onValueChange = { v -> onUpdate { it.copy(tlsTrustAnchors = v) } },
                    label = "--tls-trust-anchors (PEM path / spec)",
                    placeholder = "Optional custom root CA spec"
                )
                EditorMonoField(
                    value = draft.tlsCertCompression,
                    onValueChange = { v -> onUpdate { it.copy(tlsCertCompression = v) } },
                    label = "--tls-cert-compression",
                    placeholder = "brotli  or  zlib:brotli:zstd"
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    EditorMonoField(
                        value = draft.tlsAlps,
                        onValueChange = { v -> onUpdate { it.copy(tlsAlps = v) } },
                        label = "--tls-alps (new/old)",
                        placeholder = "new",
                        modifier = Modifier.weight(1f)
                    )
                    EditorMonoField(
                        value = draft.tlsServerPadding,
                        onValueChange = { v -> onUpdate { it.copy(tlsServerPadding = v) } },
                        label = "--tls-server-padding",
                        placeholder = "6000",
                        modifier = Modifier.weight(1f)
                    )
                }
                EditorSwitchRow("Send GREASE ECH (--enable-ech-grease)", draft.enableEchGrease) { v ->
                    onUpdate { it.copy(enableEchGrease = v) }
                }
                EditorSwitchRow("GREASE Signature Algorithms (--enable-grease-sigalgs)", draft.enableGreaseSigAlgs) { v ->
                    onUpdate { it.copy(enableGreaseSigAlgs = v) }
                }
                EditorSwitchRow("Disable GREASE (--disable-grease)", draft.disableGrease) { v ->
                    onUpdate { it.copy(disableGrease = v) }
                }
                EditorSwitchRow("Fixed Extension Order (--disable-extension-permutation)", draft.disableExtensionPermutation) { v ->
                    onUpdate { it.copy(disableExtensionPermutation = v) }
                }
                EditorSwitchRow("Disable OCSP Stapling (--disable-ocsp-stapling)", draft.disableOcspStapling) { v ->
                    onUpdate { it.copy(disableOcspStapling = v) }
                }
                EditorSwitchRow("Disable SCT (--disable-sct)", draft.disableSct) { v ->
                    onUpdate { it.copy(disableSct = v) }
                }
                EditorSwitchRow("Disable Session Ticket (--disable-session-ticket)", draft.disableSessionTicket) { v ->
                    onUpdate { it.copy(disableSessionTicket = v) }
                }
            }
        }
    }
}

@Composable
private fun EditorTorAndPsiphonTab(
    draft: ArenaProfile,
    developerOptionsEnabled: Boolean,
    onUpdate: ((ArenaProfile) -> ArenaProfile) -> Unit
) {
    val strings = LocalArenaStrings.current
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val isFa = strings.lang == AppLanguage.PERSIAN
    var showGephSecret by remember { mutableStateOf(false) }
    var cachedFreeSecret by remember { mutableStateOf("") }
    var showCachedFreeSecret by remember { mutableStateOf(false) }
    var prewarmingGeph by remember { mutableStateOf(false) }
    var prewarmPct by remember { mutableIntStateOf(0) }
    var prewarmNote by remember { mutableStateOf("") }

    LaunchedEffect(Unit) {
        cachedFreeSecret = withContext(Dispatchers.IO) {
            GephRelaySession.readCachedFreeSecret(context.filesDir)
        }
    }

    EditorSectionCard(
        title = if (isFa) "نجات‌بخش Geph5 (Sosistab3 + چند Fronting)" else "Geph5 Lifeline (Sosistab3 + Multi-Front)",
        icon = Icons.Rounded.Shield
    ) {
        if (draft.protocol == AetherProtocol.GEPH_ONLY) {
            Text(
                text = if (isFa) {
                    "پروتکل اصلی این پروفایل روی «Geph5 Lifeline (--geph-only)» قرار دارد."
                } else {
                    "Primary protocol is set to Geph5 Lifeline Standalone (--geph-only)."
                },
                style = MaterialTheme.typography.bodySmall,
                color = LocalAuraColors.current.primary
            )
        } else if (!draft.protocol.usesStandaloneOverlay) {
            Text(
                text = if (isFa) "حالت زنجیره Geph5 روی تونل" else "Geph5 Chaining Mode",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                listOf(
                    GephChainMode.OFF to "Off",
                    GephChainMode.CHAIN_INSIDE_TUNNEL to "WARP → Geph5 (--geph)",
                    GephChainMode.REVERSE_OUTSIDE_TUNNEL to "Geph5 → MASQUE (--geph-reverse)"
                ).forEach { (gm, lbl) ->
                    FilterChip(
                        selected = draft.gephChainMode == gm,
                        onClick = {
                            onUpdate { cur ->
                                val fixTor = if (gm != GephChainMode.OFF) TorChainMode.OFF else cur.torChainMode
                                val fixPsiphon = if (gm != GephChainMode.OFF) PsiphonChainMode.OFF else cur.psiphonChainMode
                                cur.copy(
                                    gephChainMode = gm,
                                    torChainMode = fixTor,
                                    psiphonChainMode = fixPsiphon
                                )
                            }
                        },
                        label = { Text(lbl) }
                    )
                }
            }
        } else {
            Text(
                text = if (isFa) {
                    "برای پیکربندی Geph5، پروتکل اصلی را روی MASQUE/WireGuard یا Geph5 Lifeline قرار دهید."
                } else {
                    "Switch primary protocol to MASQUE/WireGuard or Geph5 Lifeline to configure Geph5."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (draft.protocol == AetherProtocol.GEPH_ONLY ||
            (!draft.protocol.usesStandaloneOverlay && draft.gephChainMode != GephChainMode.OFF)
        ) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = LocalAuraColors.current.primary.copy(alpha = 0.12f)
            ) {
                Text(
                    text = when {
                        draft.gephDirectExit.isNotBlank() ->
                            if (isFa) "سطح فعال: خروج مستقیم اختصاصی (سرعت کامل بدون محدودیت + UDP)"
                            else "Active Tier: Custom Direct Exit (Full Uncapped Speed + UDP)"
                        draft.gephPlusSecret.isNotBlank() ->
                            if (isFa) "سطح فعال: کد اکانت ۲۴ رقمی (اتصال آنی ۰ ثانیه • تشخیص خودکار Free/Plus)"
                            else "Active Tier: 24-Digit Account Code (0s Instant Auth • Auto Free/Plus)"
                        else ->
                            if (isFa) "سطح فعال: نجات‌بخش رایگان خودکار (~۱.۵ مگابیت • TCP + DoH رمزنگاری‌شده)"
                            else "Active Tier: Auto Free Lifeline (~1.5 Mbps • TCP + Encrypted DoH)"
                    },
                    style = MaterialTheme.typography.labelMedium,
                    color = LocalAuraColors.current.primary,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp)
                )
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (cachedFreeSecret.isNotBlank()) {
                        Text(
                            text = if (isFa) {
                                "کد ۲۴ رقمی ناشناس دستگاه (ذخیره‌شده دائمی — بدون نیاز مجدد به پازل)"
                            } else {
                                "Device 24-Digit Anonymous Account (Saved Permanently — 0s Auth)"
                            },
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = if (showCachedFreeSecret) {
                                    cachedFreeSecret.chunked(4).joinToString(" ")
                                } else {
                                    "•••• •••• •••• •••• •••• ${cachedFreeSecret.takeLast(4)}"
                                },
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            IconButton(onClick = { showCachedFreeSecret = !showCachedFreeSecret }) {
                                Icon(
                                    imageVector = if (showCachedFreeSecret) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                    contentDescription = null
                                )
                            }
                            TextButton(
                                onClick = {
                                    clipboard.setText(AnnotatedString(cachedFreeSecret))
                                    prewarmNote = if (isFa) "کد ۲۴ رقمی کپی شد" else "24-digit backup code copied"
                                }
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(if (isFa) "کپی پشتیبان" else "Copy")
                            }
                        }
                    } else if (draft.gephPlusSecret.isBlank()) {
                        Text(
                            text = if (isFa) {
                                "اکانت ناشناس ۲۴ رقمی فقط یک‌بار ساخته و برای همیشه روی گوشی ذخیره می‌شود تا تمام اتصال‌های بعدی در کسری از ثانیه انجام شوند."
                            } else {
                                "A permanent 24-digit anonymous account is minted once and cached forever so every future connect skips PoW in 0s."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedButton(
                            enabled = !prewarmingGeph,
                            onClick = {
                                prewarmingGeph = true
                                prewarmPct = 1
                                prewarmNote = ""
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        val libDir = ArenaNative.resolvedLibraryDir(context)
                                        GephRelaySession.prewarmAccountBlocking(
                                            nativeLibDir = libDir,
                                            filesDir = context.filesDir,
                                            onProgressPct = { pct ->
                                                scope.launch { prewarmPct = pct }
                                            }
                                        )
                                    }
                                    prewarmingGeph = false
                                    res.onSuccess { minted ->
                                        cachedFreeSecret = minted
                                        prewarmNote = if (isFa) {
                                            "اکانت ۲۴ رقمی ساخته و ذخیره شد"
                                        } else {
                                            "24-digit account minted & cached"
                                        }
                                    }.onFailure { err ->
                                        prewarmNote = err.message ?: if (isFa) "خطا در پیش‌ساخت اکانت" else "Pre-mint failed"
                                    }
                                }
                            },
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text(
                                if (prewarmingGeph) {
                                    if (isFa) "در حال ساخت اکانت ناشناس ($prewarmPct٪)..."
                                    else "Minting anonymous account ($prewarmPct%)..."
                                } else {
                                    if (isFa) "ساخت پیشاپیش اکانت ۲۴ رقمی (Pre-Mint)"
                                    else "Pre-Mint 24-Digit Account Now"
                                }
                            )
                        }
                    }
                    if (cachedFreeSecret.isNotBlank() || draft.gephPlusSecret.isNotBlank()) {
                        var rotatingGeph by remember { mutableStateOf(false) }
                        OutlinedButton(
                            enabled = !prewarmingGeph && !rotatingGeph,
                            onClick = {
                                rotatingGeph = true
                                prewarmNote = ""
                                val explicitSecret = draft.gephPlusSecret.trim()
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        val libDir = ArenaNative.resolvedLibraryDir(context)
                                        GephRelaySession.rotateAccountBlocking(
                                            nativeLibDir = libDir,
                                            filesDir = context.filesDir,
                                            secretOverride = explicitSecret
                                        )
                                    }
                                    rotatingGeph = false
                                    res.onSuccess { out ->
                                        if (explicitSecret.isNotEmpty() && out.rotated && out.activeSecret.isNotBlank()) {
                                            onUpdate { it.copy(gephPlusSecret = out.activeSecret) }
                                        } else {
                                            val refreshed = GephRelaySession.readCachedFreeSecret(context.filesDir)
                                            if (refreshed.isNotBlank()) cachedFreeSecret = refreshed
                                        }
                                        val nowSec = System.currentTimeMillis() / 1000L
                                        val plusDaysLeft = out.plusExpiresUnix
                                            ?.takeIf { it > nowSec }
                                            ?.let { ((it - nowSec + 86_399L) / 86_400L).coerceAtLeast(1L) }
                                        prewarmNote = when {
                                            out.rotated && plusDaysLeft != null ->
                                                if (isFa) "کد حساب با موفقیت به نسخه ۸ ارتقا یافت • Plus فعال ($plusDaysLeft روز باقی‌مانده)"
                                                else "Code upgraded to 8-prefix • Plus active ($plusDaysLeft days left)"
                                            out.rotated ->
                                                if (isFa) "کد حساب با موفقیت به نسخه ۸ ارتقا یافت و پشتیبان‌گیری شد"
                                                else "Account code upgraded to 8-prefix (previous code backed up)"
                                            plusDaysLeft != null ->
                                                if (isFa) "کد حساب به‌روز است • اشتراک Plus فعال ($plusDaysLeft روز باقی‌مانده)"
                                                else "Code up-to-date • Geph Plus active ($plusDaysLeft days left)"
                                            else ->
                                                if (isFa) "کد حساب بررسی شد و روی نسخه جدید فعال است"
                                                else "Account code verified & already up-to-date"
                                        }
                                    }.onFailure { err ->
                                        prewarmNote = err.message
                                            ?: if (isFa) "خطا در بررسی/ارتقای کد حساب" else "Account rotation check failed"
                                    }
                                }
                            },
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.Rounded.AutoAwesome, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(
                                if (rotatingGeph) {
                                    if (isFa) "در حال بررسی و ارتقای کد حساب..." else "Checking & rotating account code..."
                                } else {
                                    if (isFa) "ارتقای کد حساب و بررسی ۷ روز Plus رایگان"
                                    else "Upgrade Code & Check 7-Day Free Plus"
                                }
                            )
                        }
                    }
                    if (prewarmNote.isNotBlank()) {
                        Text(
                            text = prewarmNote,
                            style = MaterialTheme.typography.labelSmall,
                            color = LocalAuraColors.current.primary
                        )
                    }
                }
            }

            Text(
                text = if (isFa) "کشور خروج رایگان / Plus (--geph-region)" else "Geph5 Egress Country (--geph-region)",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                listOf("", "NL", "FR", "DE", "PL", "CA").forEach { cc ->
                    FilterChip(
                        selected = draft.gephRegion.equals(cc, ignoreCase = true),
                        onClick = { onUpdate { it.copy(gephRegion = cc) } },
                        label = {
                            Text(if (cc.isEmpty()) "Auto Fastest" else "${FormatUtils.countryFlag(cc)} $cc")
                        }
                    )
                }
            }

            OutlinedTextField(
                value = draft.gephPlusSecret,
                onValueChange = { v -> onUpdate { it.copy(gephPlusSecret = v.trim()) } },
                singleLine = true,
                visualTransformation = if (showGephSecret) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showGephSecret = !showGephSecret }) {
                        Icon(
                            imageVector = if (showGephSecret) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = null
                        )
                    }
                },
                label = {
                    Text(
                        if (isFa) "کد ۲۴ رقمی اکانت Geph5 (رایگان پشتیبان یا Plus — اتصال آنی)"
                        else "Geph5 24-Digit Account Code (Free Backup or Plus — Instant 0s Auth)"
                    )
                },
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            )

            EditorSwitchRow(
                title = if (isFa) "اجبار به پل‌های TCP / Meeklike (--geph-force-tcp)"
                else "Force TCP / Meeklike Bridges (--geph-force-tcp)",
                checked = draft.gephForceTcpBridges,
                onCheckedChange = { v -> onUpdate { it.copy(gephForceTcpBridges = v) } }
            )

            EditorMonoField(
                value = draft.gephDirectExit,
                onValueChange = { v -> onUpdate { it.copy(gephDirectExit = v.trim()) } },
                label = "--geph-direct-exit (ip:port/pubkey_hex)",
                placeholder = "Optional self-hosted geph5-exit"
            )
        }
    }

    EditorSectionCard(
        title = if (isFa) "شبکه Tor و پل‌های Lyrebird" else "Tor Network & Pluggable Transports",
        icon = Icons.Rounded.Public
    ) {
        if (draft.protocol == AetherProtocol.TOR_ONLY) {
            Text(
                text = if (isFa) {
                    "پروتکل اصلی این پروفایل روی «Tor مستقل (--tor-only)» تنظیم شده است."
                } else {
                    "Primary protocol is set to Tor Standalone (--tor-only)."
                },
                style = MaterialTheme.typography.bodySmall,
                color = LocalAuraColors.current.primary
            )
        } else if (!draft.protocol.usesStandaloneOverlay) {
            Text(
                text = if (isFa) "حالت زنجیره Tor روی تونل" else "Tor Chaining Mode",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                listOf(
                    TorChainMode.OFF to "Off",
                    TorChainMode.CHAIN_INSIDE_TUNNEL to "WARP → Tor (--tor)",
                    TorChainMode.REVERSE_OUTSIDE_TUNNEL to "Tor → MASQUE (--tor-reverse)"
                ).forEach { (tm, lbl) ->
                    FilterChip(
                        selected = draft.torChainMode == tm,
                        onClick = {
                            onUpdate { cur ->
                                val fixPsiphon = if (tm == TorChainMode.REVERSE_OUTSIDE_TUNNEL &&
                                    cur.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL
                                ) PsiphonChainMode.OFF else cur.psiphonChainMode
                                val fixGeph = if (tm != TorChainMode.OFF) GephChainMode.OFF else cur.gephChainMode
                                cur.copy(
                                    torChainMode = tm,
                                    psiphonChainMode = fixPsiphon,
                                    gephChainMode = fixGeph
                                )
                            }
                        },
                        label = { Text(lbl) }
                    )
                }
            }
        } else {
            Text(
                text = if (isFa) {
                    "برای فعال‌سازی Tor، پروتکل اصلی را روی MASQUE/WireGuard یا Tor مستقل قرار دهید."
                } else {
                    "Switch primary protocol from Psiphon Standalone to configure Tor."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (draft.protocol == AetherProtocol.TOR_ONLY ||
            (!draft.protocol.usesStandaloneOverlay && draft.torChainMode != TorChainMode.OFF)
        ) {
            Text(
                text = if (isFa) "پل‌های Tor (obfs4 / webtunnel / snowflake)" else "Tor Bridge Discovery",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                listOf(
                    TorBridgeMode.AUTO to "Auto (BridgeDB + Onionoo)",
                    TorBridgeMode.FORCED_BRIDGES to "Force Bridges",
                    TorBridgeMode.MANUAL to "Manual Lines",
                    TorBridgeMode.DISABLED to "Direct Only"
                ).forEach { (bm, lbl) ->
                    FilterChip(
                        selected = draft.torBridgeMode == bm,
                        onClick = { onUpdate { it.copy(torBridgeMode = bm) } },
                        label = { Text(lbl) }
                    )
                }
            }

            if (draft.torBridgeMode == TorBridgeMode.MANUAL) {
                OutlinedTextField(
                    value = draft.torManualBridges,
                    onValueChange = { v -> onUpdate { it.copy(torManualBridges = v) } },
                    minLines = 3,
                    maxLines = 6,
                    label = { Text("Bridge lines (obfs4 / webtunnel / snowflake)") },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorMonoField(
                    value = draft.torRelays,
                    onValueChange = { v -> onUpdate { it.copy(torRelays = v) } },
                    label = "--tor-relays",
                    placeholder = "auto",
                    modifier = Modifier.weight(1f)
                )
                EditorMonoField(
                    value = draft.torRelayPorts,
                    onValueChange = { v -> onUpdate { it.copy(torRelayPorts = v) } },
                    label = "--tor-relay-ports",
                    placeholder = "web",
                    modifier = Modifier.weight(1f)
                )
                if (developerOptionsEnabled) {
                    EditorMonoField(
                        value = draft.torCountry,
                        onValueChange = { v -> onUpdate { it.copy(torCountry = v.uppercase()) } },
                        label = "--tor-country",
                        placeholder = "DE,NL",
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }

    EditorSectionCard(
        title = if (isFa) "تونل و زنجیره Psiphon" else "Psiphon Chaining & CDN Fronting",
        icon = Icons.Rounded.Layers
    ) {
        if (draft.protocol == AetherProtocol.PSIPHON_ONLY) {
            Text(
                text = if (isFa) {
                    "پروتکل اصلی این پروفایل روی «Psiphon مستقل (--psiphon-only)» تنظیم شده است."
                } else {
                    "Primary protocol is set to Psiphon Standalone (--psiphon-only)."
                },
                style = MaterialTheme.typography.bodySmall,
                color = LocalAuraColors.current.primary
            )
        } else if (!draft.protocol.usesStandaloneOverlay) {
            Text(
                text = if (isFa) "حالت زنجیره Psiphon روی تونل" else "Psiphon Chaining Mode",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                listOf(
                    PsiphonChainMode.OFF to "Off",
                    PsiphonChainMode.CHAIN_INSIDE_TUNNEL to "WARP → Psiphon (--psiphon)",
                    PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL to "Psiphon → MASQUE (--psiphon-reverse)"
                ).forEach { (pm, lbl) ->
                    FilterChip(
                        selected = draft.psiphonChainMode == pm,
                        onClick = {
                            onUpdate { cur ->
                                val fixTor = if (pm == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL &&
                                    cur.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL
                                ) TorChainMode.OFF else cur.torChainMode
                                val fixGeph = if (pm != PsiphonChainMode.OFF) GephChainMode.OFF else cur.gephChainMode
                                cur.copy(
                                    psiphonChainMode = pm,
                                    torChainMode = fixTor,
                                    gephChainMode = fixGeph
                                )
                            }
                        },
                        label = { Text(lbl) }
                    )
                }
            }
        } else {
            Text(
                text = if (isFa) {
                    "برای فعال‌سازی Psiphon، پروتکل اصلی را روی MASQUE/WireGuard یا Psiphon مستقل قرار دهید."
                } else {
                    "Switch primary protocol from Tor Standalone to configure Psiphon."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (draft.protocol == AetherProtocol.PSIPHON_ONLY ||
            (!draft.protocol.usesStandaloneOverlay && draft.psiphonChainMode != PsiphonChainMode.OFF)
        ) {
            Text(
                text = if (isFa) "حالت اتصال Psiphon (--psiphon-mode)" else "Psiphon Fronting Mode",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                listOf("auto" to "Auto", "cdn" to "CDN Meek Only", "direct" to "Direct").forEach { (m, lbl) ->
                    FilterChip(
                        selected = draft.psiphonFrontingMode == m,
                        onClick = { onUpdate { it.copy(psiphonFrontingMode = m) } },
                        label = { Text(lbl) }
                    )
                }
            }

            Text(
                text = if (isFa) "کشور خروج Psiphon (--psiphon-region)" else "Psiphon Egress Country",
                style = MaterialTheme.typography.labelLarge
            )
            EditorChipRow {
                val regions = listOf("", "DE", "NL", "US", "GB", "FR", "SE", "CH", "AT", "FI", "CA", "JP", "SG")
                regions.forEach { cc ->
                    FilterChip(
                        selected = draft.psiphonRegion.equals(cc, ignoreCase = true),
                        onClick = { onUpdate { it.copy(psiphonRegion = cc) } },
                        label = {
                            Text(if (cc.isEmpty()) "Auto Fastest" else "${FormatUtils.countryFlag(cc)} $cc")
                        }
                    )
                }
            }

            EditorMonoField(
                value = draft.psiphonCdnSets,
                onValueChange = { v -> onUpdate { it.copy(psiphonCdnSets = v) } },
                label = "--psiphon-cdn-sets",
                placeholder = "cloudflare,fastly,cloudfront,curated-fronting"
            )
            EditorMonoField(
                value = draft.psiphonCdnIps,
                onValueChange = { v -> onUpdate { it.copy(psiphonCdnIps = v) } },
                label = "--psiphon-cdn-ips",
                placeholder = "Optional custom CDN edge IPs"
            )
            EditorMonoField(
                value = draft.psiphonCdnSni,
                onValueChange = { v -> onUpdate { it.copy(psiphonCdnSni = v) } },
                label = "--psiphon-cdn-sni",
                placeholder = "Optional fronted SNI override"
            )
        }
    }
}

@Composable
private fun EditorRoutingAndZeroTrustTab(
    draft: ArenaProfile,
    developerOptionsEnabled: Boolean,
    ztSessionId: Long,
    ztBusy: Boolean,
    otpCodeInput: String,
    onOtpCodeChange: (String) -> Unit,
    onRequestZtCode: (String, String) -> Unit,
    onSubmitZtCode: (String) -> Unit,
    onUpdate: ((ArenaProfile) -> ArenaProfile) -> Unit
) {
    val strings = LocalArenaStrings.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    EditorSectionCard(
        title = if (isFa) "مسیریابی پروفایل، فیلتر کشور خروج و پراکسی بالادست" else "Routing Rules, Exit Country & Upstream",
        icon = Icons.AutoMirrored.Rounded.AltRoute
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            EditorMonoField(
                value = draft.exitLocSpec,
                onValueChange = { v -> onUpdate { it.copy(exitLocSpec = v) } },
                label = if (isFa) "سیاست کشور خروج (--exit-loc)" else "Exit Country Policy (--exit-loc)",
                placeholder = "!IR,RU,BY  or  DE,NL",
                modifier = Modifier.weight(1.8f)
            )
            EditorIntField(
                value = draft.exitLocSecs,
                onValueChange = { s -> onUpdate { it.copy(exitLocSecs = s) } },
                label = "--exit-loc-secs",
                modifier = Modifier.weight(1f)
            )
        }
        EditorChipRow {
            listOf(
                "" to "Any Exit",
                "!IR,RU,BY,CN" to "Block IR/RU/BY/CN",
                "DE,NL,SE,CH" to "EU Privacy Only"
            ).forEach { (spec, lbl) ->
                AssistChip(
                    onClick = { onUpdate { it.copy(exitLocSpec = spec) } },
                    label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                )
            }
        }

        EditorMonoField(
            value = draft.h3HandshakeVia,
            onValueChange = { v -> onUpdate { it.copy(h3HandshakeVia = v) } },
            label = if (isFa) "دستیار دست‌درازی HTTP/3 (--handshake-via)" else "H3 Handshake Helper (--handshake-via)",
            placeholder = "DE  or  socks5://127.0.0.1:1080",
            modifier = Modifier.weight(1f)
        )
        Text(
            text = if (isFa) {
                "v2.5.0: هندشیک HTTP/3 از یک کمک خارجی می‌گذرد (دو حرف کشور = psiphon آنجا؛ socks5:// یا http:// = همان پراکسی) و سرعت اتصال به همین خط می‌ماند. فقط روی masque/gool/mim با h3."
            } else {
                "v2.5.0: the HTTP/3 handshake goes through a helper abroad (a two-letter region starts psiphon there; socks5:// or http:// uses that proxy), then the connection migrates to this line at full speed. masque/gool/mim with h3 only."
            },
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        EditorSwitchRow(
            title = if (isFa) "عبور مستقیم سایت‌ها و بانک‌های داخلی (.ir و شبکه محلی)" else "Bypass Tunnel for .ir & Domestic Sites",
            checked = draft.domesticIrDirect,
            onCheckedChange = { v -> onUpdate { it.copy(domesticIrDirect = v) } }
        )
        EditorSwitchRow(
            title = if (isFa) "مسدودسازی تبلیغات و پورت اسپم ۲۵ (--route-block)" else "Block Common Ad Domains & SMTP Port 25",
            checked = draft.blockAdsAndTrackers,
            onCheckedChange = { v -> onUpdate { it.copy(blockAdsAndTrackers = v) } }
        )

        EditorMonoField(
            value = draft.routeDirect,
            onValueChange = { v -> onUpdate { it.copy(routeDirect = v) } },
            label = "--route-direct (domains / CIDRs / private)",
            placeholder = "private,example.ir,192.168.0.0/16"
        )
        EditorMonoField(
            value = draft.routeBlock,
            onValueChange = { v -> onUpdate { it.copy(routeBlock = v) } },
            label = "--route-block",
            placeholder = "ads.example.com,port:25"
        )
        EditorSwitchRow(
            title = if (isFa) "اسنیف هوشمند SNI/HTTP برای مسیریابی دقیق (--route-sniff)" else "TLS SNI & HTTP Host Sniffing (--route-sniff)",
            checked = draft.routeSniff,
            onCheckedChange = { v -> onUpdate { it.copy(routeSniff = v) } }
        )
        if (developerOptionsEnabled && draft.routeSniff) {
            EditorIntField(
                value = draft.routeSniffMs,
                onValueChange = { ms -> onUpdate { it.copy(routeSniffMs = ms) } },
                label = "--route-sniff-ms"
            )
        }
        EditorMonoField(
            value = draft.upstreamProxy,
            onValueChange = { v -> onUpdate { it.copy(upstreamProxy = v) } },
            label = if (isFa) "پراکسی بالادست (--upstream)" else "Upstream Proxy (--upstream)",
            placeholder = "socks5://127.0.0.1:1080"
        )
    }

    EditorSectionCard(
        title = strings.secZeroTrustApi,
        icon = Icons.Rounded.VerifiedUser
    ) {
        EditorMonoField(
            value = draft.apiAddress,
            onValueChange = { v -> onUpdate { it.copy(apiAddress = v) } },
            label = "WARP API Clean IP (--api-address)",
            placeholder = "162.159.137.105"
        )
        EditorSwitchRow(
            title = if (isFa) "بازسازی خودکار هویت WARP در صورت ابطال (--auto-reprovision)" else "Auto-Reprovision WARP Identity on Expiry",
            checked = draft.autoReprovision,
            onCheckedChange = { v -> onUpdate { it.copy(autoReprovision = v) } }
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            EditorMonoField(
                value = draft.apiHost,
                onValueChange = { v -> onUpdate { it.copy(apiHost = v) } },
                label = "--api-host",
                placeholder = "api.devices.cloudflare.com",
                modifier = Modifier.weight(1f)
            )
            EditorMonoField(
                value = draft.apiSni,
                onValueChange = { v -> onUpdate { it.copy(apiSni = v) } },
                label = "--api-sni",
                placeholder = "Optional SNI",
                modifier = Modifier.weight(1f)
            )
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

        EditorSwitchRow(
            title = if (isFa) "اتصال سازمانی Cloudflare Zero Trust (--team)" else "Cloudflare Zero Trust Enrollment (--team)",
            checked = draft.ztEnabled,
            onCheckedChange = { v -> onUpdate { it.copy(ztEnabled = v) } }
        )

        AnimatedVisibility(visible = draft.ztEnabled) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorMonoField(
                    value = draft.ztTeamName,
                    onValueChange = { v -> onUpdate { it.copy(ztTeamName = v) } },
                    label = if (isFa) "نام تیم سازمان (Team Name)" else "Organization Team Name",
                    placeholder = "acme"
                )

                EditorChipRow {
                    listOf(
                        ZeroTrustAuthMode.TOKEN to (if (isFa) "کد ایمیل / توکن JWT" else "Email OTP / JWT"),
                        ZeroTrustAuthMode.SERVICE_TOKEN to "Service Token (Client ID)"
                    ).forEach { (m, lbl) ->
                        FilterChip(
                            selected = draft.ztAuthMode == m,
                            onClick = { onUpdate { it.copy(ztAuthMode = m) } },
                            label = { Text(lbl) }
                        )
                    }
                }

                if (draft.ztAuthMode == ZeroTrustAuthMode.TOKEN) {
                    EditorMonoField(
                        value = draft.ztEmail,
                        onValueChange = { v -> onUpdate { it.copy(ztEmail = v) } },
                        label = if (isFa) "ایمیل سازمانی برای دریافت کد یک‌بارمصرف" else "Organization Email for OTP",
                        placeholder = "user@company.com"
                    )
                    Button(
                        onClick = { onRequestZtCode(draft.ztTeamName, draft.ztEmail) },
                        enabled = !ztBusy && draft.ztTeamName.isNotBlank() && draft.ztEmail.isNotBlank(),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(if (isFa) "ارسال کد ورود ایمیلی" else "Request Email OTP Code")
                    }

                    if (ztSessionId > 0L) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            EditorMonoField(
                                value = otpCodeInput,
                                onValueChange = onOtpCodeChange,
                                label = "6-Digit OTP",
                                placeholder = "123456",
                                modifier = Modifier.weight(1f)
                            )
                            Button(
                                onClick = { onSubmitZtCode(otpCodeInput) },
                                enabled = !ztBusy && otpCodeInput.isNotBlank()
                            ) {
                                Text(if (isFa) "تأیید" else "Verify")
                            }
                        }
                    }

                    EditorMonoField(
                        value = draft.ztAccessToken,
                        onValueChange = { v -> onUpdate { it.copy(ztAccessToken = v) } },
                        label = "Enrollment JWT (--access-token)",
                        placeholder = "eyJhbGciOi..."
                    )
                } else {
                    EditorMonoField(
                        value = draft.ztClientId,
                        onValueChange = { v -> onUpdate { it.copy(ztClientId = v) } },
                        label = "CF-Access-Client-Id (--access-id)",
                        placeholder = "xxxx.access"
                    )
                    EditorMonoField(
                        value = draft.ztClientSecret,
                        onValueChange = { v -> onUpdate { it.copy(ztClientSecret = v) } },
                        label = "CF-Access-Client-Secret (--access-secret)",
                        placeholder = "secret..."
                    )
                }

                EditorSwitchRow(
                    title = if (isFa) "عبور HTTP/HTTPS از Gateway سازمان (--gateway)" else "Route HTTP/S via Zero Trust Gateway (--gateway)",
                    checked = draft.ztGateway,
                    onCheckedChange = { v -> onUpdate { it.copy(ztGateway = v) } }
                )
            }
        }
    }
}

private fun protocolDescription(proto: AetherProtocol, isFa: Boolean): String = when (proto) {
    AetherProtocol.MASQUE_H3 ->
        if (isFa) "سریع‌ترین حالت مدرن روی QUIC با بازگشایی QUIC v2" else "Fastest HTTP/3 QUIC tunnel with QUIC v2 opener"
    AetherProtocol.MASQUE_H2 ->
        if (isFa) "مبتنی بر TCP/TLS برای شبکه‌هایی که UDP مسدود است" else "TLS/TCP fallback for networks blocking UDP/QUIC"
    AetherProtocol.WIREGUARD ->
        if (isFa) "تونل کلاسیک WireGuard با مبهم‌سازی ضد DPI" else "Lightweight WireGuard tunnel with Noize anti-DPI"
    AetherProtocol.GOOL ->
        if (isFa) "دو لایه: WireGuard درون MASQUE برای عبور از فیلترینگ شدید" else "Multi-hop WireGuard nested inside MASQUE"
    AetherProtocol.GOOL_CLASSIC ->
        if (isFa) "دو هاپ WireGuard تو در تو (WARP-in-WARP)" else "Two-hop WireGuard-in-WireGuard relay"
    AetherProtocol.MASQUE_IN_MASQUE ->
        if (isFa) "دو هاپ مستقل MASQUE تو در تو برای تغییر نقطه خروج" else "Two-hop MASQUE-in-MASQUE nested tunnel"
    AetherProtocol.TOR_ONLY ->
        if (isFa) "اتصال مستقیم به شبکه Tor با پل‌های Lyrebird" else "Standalone Arti Tor client with Lyrebird bridges"
    AetherProtocol.PSIPHON_ONLY ->
        if (isFa) "اتصال مستقل Psiphon با پشتیبانی CDN Fronting" else "Standalone Psiphon tunnel with CDN fronting"
    AetherProtocol.GEPH_ONLY ->
        if (isFa) "نجات‌بخش مستقل Geph5 با Sosistab3 و ۴ مسیر Domain Fronting هم‌زمان"
        else "Standalone Geph5 Lifeline over Sosistab3 + 4-way PriorityRace fronting"
}

private fun manualTemplates(isFa: Boolean): List<Pair<String, ArenaProfile>> = listOf(
    (if (isFa) "MASQUE H3 سریع" else "MASQUE H3 Fast") to ArenaProfile(
        protocol = AetherProtocol.MASQUE_H3,
        scanMode = ScanMode.BALANCED,
        ipStack = IpStackMode.AUTO,
        quicV2Opener = true
    ),
    (if (isFa) "🛡️ Geph5 نجات‌بخش" else "🛡️ Geph5 Lifeline") to ArenaProfile(
        protocol = AetherProtocol.GEPH_ONLY,
        domesticIrDirect = true
    ),
    (if (isFa) "MASQUE H2 + فرگمنت" else "MASQUE H2 + Fragment") to ArenaProfile(
        protocol = AetherProtocol.MASQUE_H2,
        ipStack = IpStackMode.AUTO,
        fragmentEnabled = true,
        fragmentSize = "8-16",
        fragmentDelay = "2-10",
        noizeProfile = NoizeProfile.GFW
    ),
    (if (isFa) "Gool دو لایه" else "Gool Multi-Hop") to ArenaProfile(
        protocol = AetherProtocol.GOOL,
        scanMode = ScanMode.VERIFIED,
        ipStack = IpStackMode.AUTO,
        noizeProfile = NoizeProfile.BALANCED
    ),
    (if (isFa) "زنجیره Geph5 → MASQUE" else "Geph5 → MASQUE") to ArenaProfile(
        protocol = AetherProtocol.MASQUE_H2,
        ipStack = IpStackMode.AUTO,
        gephChainMode = GephChainMode.REVERSE_OUTSIDE_TUNNEL,
        gephRegion = "NL"
    ),
    (if (isFa) "خروج اروپا (DE/NL)" else "EU Exit (DE/NL)") to ArenaProfile(
        protocol = AetherProtocol.MASQUE_H3,
        ipStack = IpStackMode.AUTO,
        exitLocSpec = "DE,NL,SE,CH"
    ),
    (if (isFa) "زنجیره WARP → Psiphon" else "WARP → Psiphon") to ArenaProfile(
        protocol = AetherProtocol.MASQUE_H3,
        ipStack = IpStackMode.AUTO,
        psiphonChainMode = PsiphonChainMode.CHAIN_INSIDE_TUNNEL,
        psiphonRegion = "DE"
    ),
    (if (isFa) "زنجیره WARP → Tor" else "WARP → Tor") to ArenaProfile(
        protocol = AetherProtocol.MASQUE_H3,
        ipStack = IpStackMode.AUTO,
        torChainMode = TorChainMode.CHAIN_INSIDE_TUNNEL,
        torBridgeMode = TorBridgeMode.AUTO
    )
)

@Composable
private fun EditorSectionCard(
    title: String,
    icon: ImageVector,
    content: @Composable ColumnScope.() -> Unit
) {
    val aura = LocalAuraColors.current
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.9f)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = aura.primary, modifier = Modifier.size(20.dp))
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }
            content()
        }
    }
}

@Composable
private fun EditorChipRow(content: @Composable RowScope.() -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        content = content
    )
}

@Composable
private fun EditorSwitchRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier
                .weight(1f)
                .padding(end = 10.dp)
        )
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun EditorMonoField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String,
    modifier: Modifier = Modifier.fillMaxWidth()
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        label = { Text(label, style = MaterialTheme.typography.labelSmall) },
        placeholder = { Text(placeholder, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) },
        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
        shape = RoundedCornerShape(12.dp),
        modifier = modifier
    )
}

@Composable
private fun EditorIntField(
    value: Int,
    onValueChange: (Int) -> Unit,
    label: String,
    modifier: Modifier = Modifier
) {
    var text by remember(value) { mutableStateOf(value.toString()) }
    OutlinedTextField(
        value = text,
        onValueChange = { raw ->
            val filtered = raw.filter { it.isDigit() }.take(5)
            text = filtered
            filtered.toIntOrNull()?.let(onValueChange)
        },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        label = { Text(label, style = MaterialTheme.typography.labelSmall) },
        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
        shape = RoundedCornerShape(12.dp),
        modifier = modifier
    )
}
