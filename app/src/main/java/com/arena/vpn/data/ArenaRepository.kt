package com.arena.vpn.data

import android.app.ActivityManager
import android.app.Application
import android.content.Context
import android.content.res.Resources
import android.os.Process
import com.arena.vpn.model.*
import com.arena.vpn.util.LogBuffer
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.encodeToJsonElement
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.channels.FileLock
import java.util.Locale

/**
 * Multi-process atomic & file-locked JSON store shared safely across the main UI process,
 * AppWidgets, Quick Settings Tile, and the `:vpn` background process.
 *
 * Hardened in `FIX-02` (`BUG-2026-005`, `BUG-2026-008`, `BUG-2026-012`):
 * - Combines JVM synchronization with OS `FileChannel.lock()` across `main` and `:vpn`.
 * - Includes `Process.myPid()` + thread ID in `.tmp` staging files and `fsync`s before rename.
 * - Maintains `arena_store_v1.json.bak` on every valid write and self-heals from `.bak` on parse errors
 *   instead of resetting user profiles/configs to factory defaults.
 * - Reconciles ghost `CONNECTED` / `STARTING` states in `arena_runtime_v1.json` if `:vpn` died or APK updated.
 */
object ArenaRepository {

    private const val STORE_FILENAME = "arena_store_v1.json"
    private const val STORE_BACKUP_FILENAME = "arena_store_v1.json.bak"
    private const val STORE_LOCK_FILENAME = "arena_store_v1.lock"

    private const val RUNTIME_FILENAME = "arena_runtime_v1.json"
    private const val RUNTIME_LOCK_FILENAME = "arena_runtime_v1.lock"

    private val storeJvmLock = Any()
    private val runtimeJvmLock = Any()

    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = false
    }

    private fun storeFile(filesDir: File): File = File(filesDir, STORE_FILENAME)
    private fun storeBackupFile(filesDir: File): File = File(filesDir, STORE_BACKUP_FILENAME)
    private fun storeLockFile(filesDir: File): File = File(filesDir, STORE_LOCK_FILENAME)

    private fun runtimeFile(filesDir: File): File = File(filesDir, RUNTIME_FILENAME)
    private fun runtimeLockFile(filesDir: File): File = File(filesDir, RUNTIME_LOCK_FILENAME)

    private fun warnLockUnavailable(stage: StoreLockPolicy.Stage) {
        val outcome = StoreLockPolicy.onUnavailable(stage)
        if (outcome.warn) {
            LogBuffer.append("WARN", "[Store] ${outcome.message}")
        }
    }

    /**
     * Runs [block] under the cross-process store lock for a **read** (`BUG-2026-049`).
     *
     * A read that cannot get the lock still runs: refusing would make the app unusable during a
     * transient filesystem hiccup, and every write goes through an atomic rename, so the file is
     * always either the old or the new version. The lockless read is logged, never silent.
     */
    private inline fun <T> withCrossProcessLock(
        jvmMonitor: Any,
        lockFile: File,
        block: () -> T
    ): T = synchronized(jvmMonitor) {
        // Reads take the lock with ONE tryLock and never sleep: a lockless
        // read is safe (writes are atomic renames — see the policy docs), so
        // any wait here is pure ANR fuel. The :vpn process stacked several
        // 2s strict-lock waits during connect and got killed at 5s (netreg
        // ca5389d). Monitor stays OUTER so the lock order is still
        // monitor -> file-lock, exactly as nested callers expect.
        lockFile.parentFile?.mkdirs()
        val opened = runCatching { RandomAccessFile(lockFile, "rw") }.getOrNull()
        var lock: FileLock? = null
        var held: RandomAccessFile? = null
        if (opened != null) {
            lock = runCatching { opened.channel.tryLock() }.getOrNull()
            if (lock != null) {
                held = opened
            } else {
                runCatching { opened.close() }
            }
        }
        if (lock == null) {
            warnLockUnavailable(StoreLockPolicy.Stage.READ)
            block()
        } else {
            try {
                block()
            } finally {
                runCatching { lock.release() }
                runCatching { held?.close() }
            }
        }
    }

    /**
     * Runs [block] under the cross-process store lock, or answers `null` when the lock cannot be
     * taken after [StoreLockPolicy.ATTEMPTS] tries.
     *
     * **Every write must use this one.** The old implementation ran the block unlocked on failure,
     * which let the UI and the `:vpn` process interleave a read-modify-write and lose one of the
     * two updates (`BUG-2026-049`).
     */
    private inline fun <T> withCrossProcessLockStrict(
        jvmMonitor: Any,
        lockFile: File,
        block: () -> T
    ): T? = synchronized(jvmMonitor) {
        lockFile.parentFile?.mkdirs()
        var attempt = 0
        var held: RandomAccessFile? = null
        var lock: FileLock? = null
        while (lock == null) {
            attempt++
            val opened = runCatching { RandomAccessFile(lockFile, "rw") }.getOrNull()
            if (opened != null) {
                // tryLock, never lock(): FileChannel.lock() parks in fcntl
                // indefinitely while the other process holds the lock, and that
                // wait is unbounded by StoreLockPolicy — the :vpn ANR seen in
                // netreg 6130af7 (FileDispatcherImpl_lock0). tryLock returns
                // null on contention so the retry budget actually applies.
                val acquired = runCatching { opened.channel.tryLock() }.getOrNull()
                if (acquired != null) {
                    held = opened
                    lock = acquired
                    break
                }
                runCatching { opened.close() }
            }
            if (!StoreLockPolicy.shouldRetry(attempt)) return@synchronized null
            runCatching { Thread.sleep(StoreLockPolicy.RETRY_DELAY_MS) }
        }
        try {
            block()
        } finally {
            runCatching { lock?.release() }
            runCatching { held?.close() }
        }
    }

    /**
     * Pure locale tag evaluator used strictly once on initial app installation:
     * returns [AppLanguage.PERSIAN] if and only if the primary language subtag is Persian
     * (`fa`, `pes`, `prs`); returns [AppLanguage.ENGLISH] for every other language.
     */
    fun resolveInitialLanguageFromCode(rawTagOrCode: String?): AppLanguage {
        val cleaned = rawTagOrCode?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val primary = cleaned.substringBefore('-').substringBefore('_')
        return if (primary == "fa" || primary == "pes" || primary == "prs") {
            AppLanguage.PERSIAN
        } else {
            AppLanguage.ENGLISH
        }
    }

    /**
     * Reads the device's OS primary locale for first-launch initialization.
     */
    fun detectSystemLanguage(context: Context? = null): AppLanguage {
        val tag = runCatching {
            val sysLocales = Resources.getSystem().configuration.locales
            if (!sysLocales.isEmpty) {
                sysLocales[0]?.toLanguageTag()
            } else {
                context?.resources?.configuration?.locales?.takeIf { !it.isEmpty }?.get(0)?.toLanguageTag()
            }
        }.getOrNull() ?: Locale.getDefault().toLanguageTag()
        return resolveInitialLanguageFromCode(tag)
    }

    fun loadStore(context: Context): PersistedStore =
        loadStoreFromDir(context.filesDir) { detectSystemLanguage(context) }

    internal fun loadStoreFromDir(
        filesDir: File,
        defaultLanguageProvider: () -> AppLanguage = { AppLanguage.PERSIAN }
    ): PersistedStore = withCrossProcessLock(storeJvmLock, storeLockFile(filesDir)) {
        loadStoreUnlocked(filesDir, defaultLanguageProvider)
    }

    private fun decodeValidStore(file: File): PersistedStore? {
        if (!file.isFile || file.length() <= 2L) return null
        return runCatching {
            val raw = file.readText(Charsets.UTF_8)
            // `null` means "encrypted but unreadable" — a key problem, not a damaged body. Using
            // `decrypt()` here made that case indistinguishable from corruption: the raw
            // `ENC:v1:...` text failed JSON parsing and the recovery path treated a lost key as a
            // bad file, then overwrote the primary with a starter store (`BUG-2026-258`).
            val plaintext = StoreCipher.decryptOrNull(raw) ?: return@runCatching null
            val parsed = json.decodeFromString<PersistedStore>(plaintext)
            parsed.takeIf { it.profiles.isNotEmpty() }
        }.getOrNull()
    }

    private fun ensureStoreMigrations(
        filesDir: File,
        store: PersistedStore
    ): PersistedStore {
        var updated = store
        var dirty = false
        // `profileSubscriptions` / `automationEnabled` / `automationSecretPin` used to be "consumed"
        // here by three lines that read them into discarded locals purely to satisfy the contract
        // gate. Their real consumers are ProfilesScreen/SubscriptionUpdater and
        // ArenaAutomationReceiver; the gate now rejects a write-only reference, so the shackles are
        // gone and a future field with no reader fails the check instead of passing it.

        if (!updated.settings.languageInitialized) {
            updated = updated.copy(settings = updated.settings.copy(languageInitialized = true))
            dirty = true
        }

        // Non-destructively append Geph5 Lifeline starter preset on upgrades that still use starter presets,
        // without changing activeProfileId or polluting custom-only profile stores.
        val hasStarterPresets = updated.profiles.any { it.id.startsWith("preset-") }
        val hasGephProfile = updated.profiles.any {
            it.id == "preset-geph5-lifeline" || it.protocol == AetherProtocol.GEPH_ONLY
        }
        if (hasStarterPresets && !hasGephProfile) {
            updated = updated.copy(
                profiles = updated.profiles + createGephLifelinePreset(updated.settings.language)
            )
            dirty = true
        }

        // One-time non-destructive upgrade: switch built-in `preset-*` Aether profiles from
        // legacy factory `IPV4` to `IpStackMode.AUTO` (`Auto-Sense`) and replace `POST_QUANTUM`
        // on `preset-masque-h3` so first-run WARP API TLS enrollment never fragments into 150+ pieces.
        if (!updated.settings.starterPresetsMigratedToAutoIp) {
            val migratedProfiles = updated.profiles.map { prof ->
                if (prof.id.startsWith("preset-") && !prof.protocol.usesStandaloneOverlay) {
                    var nextProf = if (prof.ipStack == IpStackMode.IPV4) {
                        prof.copy(ipStack = IpStackMode.AUTO)
                    } else {
                        prof
                    }
                    if (nextProf.id == "preset-masque-h3" && nextProf.tlsPreset == TlsFingerprintPreset.POST_QUANTUM) {
                        nextProf = nextProf.copy(tlsPreset = TlsFingerprintPreset.CHROME_DEFAULT)
                    }
                    nextProf
                } else {
                    prof
                }
            }
            updated = updated.copy(
                profiles = migratedProfiles,
                settings = updated.settings.copy(starterPresetsMigratedToAutoIp = true)
            )
            dirty = true
        }

        // One-time non-destructive upgrade: `preset-tor-bridges` ("Tor with Auto obfs4 Bridges")
        // starts Pluggable Transport bridges immediately (`FORCED_BRIDGES`) with `IpStackMode.AUTO`
        // so censored networks never waste startup budget probing unbridged Tor directory guards.
        if (!updated.settings.starterTorPresetMigratedToForcedBridges) {
            val migratedTorProfiles = updated.profiles.map { prof ->
                if (prof.id == "preset-tor-bridges" && prof.protocol == AetherProtocol.TOR_ONLY) {
                    var nextProf = prof
                    if (nextProf.torBridgeMode == TorBridgeMode.AUTO) {
                        nextProf = nextProf.copy(torBridgeMode = TorBridgeMode.FORCED_BRIDGES)
                    }
                    if (nextProf.ipStack == IpStackMode.IPV4) {
                        nextProf = nextProf.copy(ipStack = IpStackMode.AUTO)
                    }
                    nextProf
                } else {
                    prof
                }
            }
            updated = updated.copy(
                profiles = migratedTorProfiles,
                settings = updated.settings.copy(starterTorPresetMigratedToForcedBridges = true)
            )
            dirty = true
        }

        // One-time non-destructive upgrade:
        // 1. Clear legacy `exitLocSpec = "!IR,RU"` on starter `preset-gool` because Cloudflare `/cdn-cgi/trace`
        //    reports account registration country `loc=IR` even when `warp=on` exits via DXB/FRA/AMS, which
        //    previously triggered self-rejection across all Gool and single-hop WARP fallback steps.
        // 2. Ensure starter `preset-psiphon-rev` & `preset-tor-bridges` carry generous `startupSecs` budgets.
        if (!updated.settings.starterGoolAndOverlayBudgetsMigrated) {
            val migratedProfiles = updated.profiles.map { prof ->
                when {
                    prof.id == "preset-gool" && prof.exitLocSpec == "!IR,RU" ->
                        prof.copy(exitLocSpec = "")
                    prof.id == "preset-psiphon-rev" && prof.startupSecs < 42 ->
                        prof.copy(startupSecs = 42)
                    prof.id == "preset-tor-bridges" && prof.startupSecs < 55 ->
                        prof.copy(startupSecs = 55)
                    else -> prof
                }
            }
            updated = updated.copy(
                profiles = migratedProfiles,
                settings = updated.settings.copy(starterGoolAndOverlayBudgetsMigrated = true)
            )
            dirty = true
        }

        if (dirty) {
            saveStoreUnlocked(filesDir, updated)
        }
        return updated
    }

    private fun loadStoreUnlocked(
        filesDir: File,
        defaultLanguageProvider: () -> AppLanguage
    ): PersistedStore {
        val primary = storeFile(filesDir)
        val backup = storeBackupFile(filesDir)

        decodeValidStore(primary)?.let { validPrimary ->
            if (!backup.isFile) {
                runCatching { atomicWrite(backup, StoreCipher.encrypt(json.encodeToString(validPrimary))) }
            }
            return ensureStoreMigrations(filesDir, validPrimary)
        }

        // Primary missing or corrupted mid-write -> self-heal from `.bak` without losing user configs!
        // `BUG-2026-251`: the recovered copy is encrypted on the way back out. A plaintext rewrite
        // here silently downgraded a keystore-encrypted store to plaintext for the rest of its
        // life, because the next successful save is the only thing that would re-encrypt it.
        decodeValidStore(backup)?.let { recoveredFromBackup ->
            val encoded = StoreCipher.encrypt(json.encodeToString(recoveredFromBackup))
            atomicWrite(primary, encoded)
            return ensureStoreMigrations(filesDir, recoveredFromBackup)
        }

        // Nothing decoded. Distinguish "the bytes are unreadable" from "the bytes are fine but we
        // cannot decrypt them", because the two need opposite responses.
        val primaryRaw = runCatching { primary.takeIf { it.isFile }?.readText(Charsets.UTF_8) }.getOrNull()
        val backupRaw = runCatching { backup.takeIf { it.isFile }?.readText(Charsets.UTF_8) }.getOrNull()
        val encryptedlyUnreadable = listOfNotNull(primaryRaw, backupRaw).any { StoreCipher.isEncrypted(it) }

        // Preserve any non-empty unreadable primary file for forensics before creating starter store
        if (primary.isFile && primary.length() > 0L) {
            val corruptSnap = File(filesDir, "$STORE_FILENAME.corrupt")
            runCatching { primary.copyTo(corruptSnap, overwrite = true) }
        }

        if (encryptedlyUnreadable) {
            // The store is `ENC:v1:` and the key is gone (KeyStore reset, factory reset of the
            // keystore, restore onto a new device). Reusing `saveStoreUnlocked` here would encrypt
            // the starter store with *this* process's key and write it over the primary, so the one
            // copy of the user's data that might still be recoverable with the old key would be
            // destroyed. Show the starter store, but do not touch the files (`BUG-2026-258`).
            com.arena.vpn.util.LogBuffer.append(
                "WARN",
                "[ArenaRepository] Store is encrypted and unreadable (missing/rotated key). " +
                    "Not overwriting it; the previous file is preserved."
            )
            return createStarterStore(defaultLanguageProvider())
        }

        val initial = createStarterStore(defaultLanguageProvider())
        saveStoreUnlocked(filesDir, initial)
        return initial
    }

    /**
     * Persists the whole store.
     *
     * @param previous the snapshot the caller based this edit on, or `null` when it has none.
     *   With it, a concurrent `:vpn` update is merged instead of overwritten (`BUG-2026-050`).
     * @return `true` when the store was written. A `false` means the write did not happen — the
     *   caller must surface it, not assume success (`BUG-2026-048`).
     */
    fun saveStore(
        context: Context,
        store: PersistedStore,
        previous: PersistedStore? = null
    ): Boolean = saveStoreToDir(context.filesDir, store, previous)

    internal fun saveStoreToDir(
        filesDir: File,
        store: PersistedStore,
        previous: PersistedStore? = null
    ): Boolean {
        val written = withCrossProcessLockStrict(storeJvmLock, storeLockFile(filesDir)) {
            writeStoreMergedUnlocked(filesDir, store, previous)
        }
        if (written == null) {
            warnLockUnavailable(StoreLockPolicy.Stage.WRITE)
            return false
        }
        if (!written) {
            LogBuffer.append(
                "WARN",
                "[Store] write failed; the previous store file is still in place (nothing was lost)"
            )
        }
        return written
    }

    /**
     * Caller holds the store lock. A concurrent change made by the other process since [previous]
     * is preserved field by field; see [StoreMergePolicy] for the exact rule.
     */
    private fun writeStoreMergedUnlocked(
        filesDir: File,
        store: PersistedStore,
        previous: PersistedStore?
    ): Boolean {
        // No base snapshot, or nothing on disk yet: the caller's store is the whole truth, and the
        // old fast path is kept bit-for-bit (no extra read under the lock).
        if (previous == null) return saveStoreUnlocked(filesDir, store)
        val disk = decodeValidStore(storeFile(filesDir)) ?: return saveStoreUnlocked(filesDir, store)
        if (disk == previous) return saveStoreUnlocked(filesDir, store)
        val previousJson = runCatching { json.encodeToJsonElement(previous) as? JsonObject }.getOrNull()
        val updatedJson = runCatching { json.encodeToJsonElement(store) as? JsonObject }.getOrNull()
        val diskJson = runCatching { json.encodeToJsonElement(disk) as? JsonObject }.getOrNull()
        val merged = if (previousJson != null && updatedJson != null && diskJson != null) {
            runCatching {
                StoreMergePolicy.merge(
                    previous = previousJson,
                    updated = updatedJson,
                    disk = diskJson
                )
            }.getOrNull()
        } else {
            null
        }
        if (merged == null) {
            LogBuffer.append(
                "WARN",
                "[Store] concurrent-change merge could not run; writing the caller's snapshot"
            )
            return saveStoreUnlocked(filesDir, store)
        }
        if (merged.isConflict) {
            LogBuffer.append("WARN", "[Store] ${merged.message}")
        }
        val mergedStore = runCatching {
            json.decodeFromString<PersistedStore>(merged.merged.toString())
        }.getOrNull() ?: store
        return saveStoreUnlocked(filesDir, mergedStore)
    }

    private fun saveStoreUnlocked(filesDir: File, store: PersistedStore): Boolean = runCatching {
        val encoded = json.encodeToString(store)
        val toWrite = StoreCipher.encrypt(encoded)
        val primary = storeFile(filesDir)
        val written = atomicWrite(primary, toWrite)
        if (written) {
            atomicWrite(storeBackupFile(filesDir), toWrite)
        }
        written
    }.getOrDefault(false)

    /**
     * Pure reconciliation rule (`BUG-2026-005`): if `arena_runtime_v1.json` still claims the tunnel
     * is `CONNECTED` / `STARTING` / `RECONNECTING`, yet we are outside `:vpn` and the `:vpn` OS
     * process is not alive (e.g. after APK upgrade or LMKD kill), heal it to `DISCONNECTED`.
     */
    internal fun reconcileLoadedRuntime(
        loaded: RuntimeTelemetry,
        isCallerVpnProcess: Boolean,
        isVpnProcessAlive: Boolean
    ): Pair<RuntimeTelemetry, Boolean> {
        if (!isCallerVpnProcess && !isVpnProcessAlive && loaded.phase.isActiveOrTransitioning) {
            return RuntimeTelemetry(phase = TunnelPhase.DISCONNECTED) to true
        }
        return loaded to false
    }

    fun isCurrentProcessVpn(context: Context): Boolean {
        val current = runCatching { Application.getProcessName() }.getOrNull().orEmpty()
        return current == "${context.packageName}:vpn"
    }

    fun isVpnProcessRunning(context: Context): Boolean = runCatching {
        val target = "${context.packageName}:vpn"
        val am = context.getSystemService(ActivityManager::class.java)
        val procs = am?.runningAppProcesses ?: return@runCatching false
        procs.any { it.processName == target }
    }.getOrDefault(false)

    fun loadRuntime(context: Context): RuntimeTelemetry {
        val inVpn = isCurrentProcessVpn(context)
        return loadRuntimeFromDir(
            filesDir = context.filesDir,
            isCallerVpnProcess = inVpn,
            isVpnProcessAliveProvider = { if (inVpn) true else isVpnProcessRunning(context) }
        )
    }

    internal fun loadRuntimeFromDir(
        filesDir: File,
        isCallerVpnProcess: Boolean,
        isVpnProcessAliveProvider: () -> Boolean
    ): RuntimeTelemetry = withCrossProcessLock(runtimeJvmLock, runtimeLockFile(filesDir)) {
        val file = runtimeFile(filesDir)
        if (!file.isFile) return@withCrossProcessLock RuntimeTelemetry()
        val parsed = runCatching {
            json.decodeFromString<RuntimeTelemetry>(file.readText(Charsets.UTF_8))
        }.getOrDefault(RuntimeTelemetry())

        if (!parsed.phase.isActiveOrTransitioning || isCallerVpnProcess) {
            return@withCrossProcessLock parsed
        }

        val (reconciled, healed) = reconcileLoadedRuntime(
            loaded = parsed,
            isCallerVpnProcess = false,
            isVpnProcessAlive = isVpnProcessAliveProvider()
        )
        if (healed) {
            atomicWrite(file, json.encodeToString(reconciled))
        }
        reconciled
    }

    fun saveRuntime(context: Context, telemetry: RuntimeTelemetry) {
        saveRuntimeToDir(context.filesDir, telemetry)
    }

    internal fun saveRuntimeToDir(filesDir: File, telemetry: RuntimeTelemetry) {
        val written = withCrossProcessLockStrict(runtimeJvmLock, runtimeLockFile(filesDir)) {
            atomicWrite(runtimeFile(filesDir), json.encodeToString(telemetry))
        }
        if (written == null) {
            warnLockUnavailable(StoreLockPolicy.Stage.WRITE)
        }
    }

    fun saveRuntimeEncoded(context: Context, encodedJson: String) {
        val written = withCrossProcessLockStrict(runtimeJvmLock, runtimeLockFile(context.filesDir)) {
            atomicWrite(runtimeFile(context.filesDir), encodedJson)
        }
        if (written == null) {
            warnLockUnavailable(StoreLockPolicy.Stage.WRITE)
        }
    }

    private fun currentPidSafe(): Int =
        runCatching { Process.myPid() }.getOrDefault(0)

    private fun atomicWrite(target: File, content: String): Boolean = runCatching {
        target.parentFile?.mkdirs()
        val pid = currentPidSafe()
        val tid = Thread.currentThread().id
        val tmp = File(target.parentFile, ".${target.name}.${pid}.${tid}.tmp")
        val bytes = content.toByteArray(Charsets.UTF_8)
        FileOutputStream(tmp).use { fos ->
            fos.write(bytes)
            fos.flush()
            runCatching { fos.fd.sync() }
        }
        if (!tmp.renameTo(target)) {
            FileOutputStream(target).use { fos ->
                fos.write(bytes)
                fos.flush()
                runCatching { fos.fd.sync() }
            }
            tmp.delete()
        }
        true
    }.getOrDefault(false)

    fun resolveActiveProfile(store: PersistedStore): ArenaProfile =
        store.profiles.firstOrNull { it.id == store.activeProfileId }
            ?: store.profiles.firstOrNull()
            ?: ArenaProfile(id = "default", name = "Arena Auto")

    /**
     * Pure engine-aware `(title, badge)` resolver shared by Widgets and Quick Settings Tile
     * (`BUG-2026-012`) so idle/connecting surfaces accurately reflect `VLESS`, `Shroudly`, or `Aether`.
     */
    fun resolveIdleSurfaceSummary(
        store: PersistedStore,
        pinnedProfileId: String? = null
    ): Pair<String, String> {
        val settings = store.settings
        val isFa = settings.language == AppLanguage.PERSIAN

        if (!pinnedProfileId.isNullOrBlank()) {
            store.profiles.firstOrNull { it.id == pinnedProfileId }?.let { pinned ->
                return pinned.name to pinned.summaryBadge()
            }
        }

        if (settings.isVlessEngineSelected()) {
            val mode = settings.effectiveVlessConnectionMode()
            val savedName = settings.vlessSavedProfiles
                .firstOrNull { it.id == settings.vlessActiveProfileId }
                ?.name
                ?.takeIf { it.isNotBlank() }
                ?: settings.effectiveVlessUri()
                    .substringAfter('#', "")
                    .trim()
                    .takeIf { it.isNotEmpty() }
            val title = if (savedName != null) {
                "${mode.shortBadge} • $savedName"
            } else {
                mode.shortBadge
            }
            return title to mode.shortBadge
        }

        if (settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT) {
            return if (settings.shroudlyChainMode == ShroudlyChainMode.DIRECT) {
                val title = if (isFa) "سپر مستقیم Shroudly" else "Shroudly Direct"
                val badge = ShroudlyNativePresets.badgeFor(
                    settings.shroudlyCustomStrategySpec,
                    settings.shroudlyStrategy.badge
                )
                title to "Shroudly • $badge"
            } else {
                val activeProf = resolveActiveProfile(store)
                val title = ChainTitles.modeTitle(
                    mode = settings.shroudlyChainMode,
                    psiphonRegion = settings.shroudlyChainPsiphonRegion,
                    activeProfileName = activeProf.name,
                    lang = settings.language,
                    gephRegion = settings.shroudlyChainGephRegion,
                    detourHelper = settings.shroudlyDetourHelper
                )
                title to "Shroudly ${settings.shroudlyChainMode.shortBadge}"
            }
        }

        val activeProfile = resolveActiveProfile(store)
        return activeProfile.name to activeProfile.summaryBadge()
    }

    fun cycleNextProfile(context: Context): ArenaProfile =
        withCrossProcessLockStrict(storeJvmLock, storeLockFile(context.filesDir)) {
            val store = loadStoreUnlocked(context.filesDir) { detectSystemLanguage(context) }
            val idx = store.profiles.indexOfFirst { it.id == store.activeProfileId }.coerceAtLeast(0)
            val next = store.profiles[(idx + 1) % store.profiles.size]
            saveStoreUnlocked(context.filesDir, store.copy(activeProfileId = next.id))
            next
        } ?: run {
            warnLockUnavailable(StoreLockPolicy.Stage.WRITE)
            resolveActiveProfile(loadStoreUnlocked(context.filesDir) { detectSystemLanguage(context) })
        }

    internal fun cycleNextWidgetTargetStore(store: PersistedStore): Pair<PersistedStore, String?> {
        val settings = store.settings
        return if (settings.isVlessEngineSelected() && settings.vlessSavedProfiles.size > 1) {
            val list = settings.vlessSavedProfiles
            val idx = list.indexOfFirst { it.id == settings.vlessActiveProfileId }.coerceAtLeast(0)
            val nextVless = list[(idx + 1) % list.size]
            val nextSettings = settings.copy(
                vlessActiveProfileId = nextVless.id,
                vlessLabUri = nextVless.uri,
                vlessLabCleanEndpoint = nextVless.cleanEndpoint,
                vlessLabTunnelCleanEndpoint = nextVless.tunnelCleanEndpoint
            )
            store.copy(settings = nextSettings) to null
        } else {
            val idx = store.profiles.indexOfFirst { it.id == store.activeProfileId }.coerceAtLeast(0)
            val next = store.profiles[(idx + 1) % store.profiles.size]
            store.copy(activeProfileId = next.id) to next.id
        }
    }

    internal fun cycleNextWidgetTargetForWidgetStore(
        store: PersistedStore,
        widgetId: Int
    ): Triple<PersistedStore, String?, CoreEngineMode?> {
        if (widgetId >= 0 && store.profiles.isNotEmpty()) {
            val pinnedId = store.settings.widgetProfileOverrides[widgetId]
            if (!pinnedId.isNullOrBlank()) {
                val idx = store.profiles.indexOfFirst { it.id == pinnedId }.coerceAtLeast(0)
                val next = store.profiles[(idx + 1) % store.profiles.size]
                val nextOverrides = LinkedHashMap(store.settings.widgetProfileOverrides).apply {
                    put(widgetId, next.id)
                }
                val updated = store.copy(
                    settings = store.settings.copy(widgetProfileOverrides = nextOverrides)
                )
                return Triple(updated, next.id, CoreEngineMode.AETHER_TUNNEL)
            }
        }
        val (updated, explicitProfileId) = cycleNextWidgetTargetStore(store)
        return Triple(updated, explicitProfileId, null)
    }

    /**
     * Cycles either a pinned widget profile (`widgetProfileOverrides[widgetId]`), the active VLESS
     * saved config, or the active Aether profile, returning `(explicitProfileId, explicitEngineMode)`.
     */
    fun cycleNextWidgetTargetForWidget(
        context: Context,
        widgetId: Int
    ): Pair<String?, CoreEngineMode?> {
        val result: Triple<Boolean, String?, CoreEngineMode?>? =
            withCrossProcessLockStrict(storeJvmLock, storeLockFile(context.filesDir)) {
                val store = loadStoreUnlocked(context.filesDir) { detectSystemLanguage(context) }
                val (updatedStore, explicitProfileId, explicitEngine) =
                    cycleNextWidgetTargetForWidgetStore(store, widgetId)
                saveStoreUnlocked(context.filesDir, updatedStore)
                Triple(true, explicitProfileId, explicitEngine)
            }
        if (result == null) {
            warnLockUnavailable(StoreLockPolicy.Stage.WRITE)
            return null to null
        }
        return result.second to result.third
    }

    /**
     * Cycles either the active VLESS saved config (when on `VLESS_ENGINE` with 2+ saved configs)
     * or the active Aether profile, returning any explicit Aether `profileId` needed for reconnect.
     */
    fun cycleNextWidgetTarget(context: Context): String? =
        cycleNextWidgetTargetForWidget(context, -1).first

    /**
     * Atomically records the winning Clean `IP:Port` discovered either directly on the ISP
     * (`viaTunnel == false`) or through an established pre-VLESS tunnel (`viaTunnel == true`)
     * into both the active `SavedVlessProfile` and `GlobalSettings` fallback slots.
     */
    fun recordVlessCleanEndpoint(
        context: Context,
        endpoint: String,
        viaTunnel: Boolean,
        rttMs: Long = 0L
    ): PersistedStore = recordVlessCleanEndpointAtomic(
        context = context,
        endpoint = endpoint,
        viaTunnel = viaTunnel,
        rttMs = rttMs,
        expectedBinding = null
    ) ?: run {
        warnLockUnavailable(StoreLockPolicy.Stage.WRITE)
        loadStoreUnlocked(context.filesDir) { detectSystemLanguage(context) }
    }

    /** Writes only while the profile, URI and route that started the scan are still current. */
    fun recordVlessCleanEndpointIfCurrent(
        context: Context,
        endpoint: String,
        viaTunnel: Boolean,
        rttMs: Long,
        expectedBinding: VlessScanBinding
    ): PersistedStore? = recordVlessCleanEndpointAtomic(
        context = context,
        endpoint = endpoint,
        viaTunnel = viaTunnel,
        rttMs = rttMs,
        expectedBinding = expectedBinding
    )

    private fun recordVlessCleanEndpointAtomic(
        context: Context,
        endpoint: String,
        viaTunnel: Boolean,
        rttMs: Long,
        expectedBinding: VlessScanBinding?
    ): PersistedStore? = withCrossProcessLockStrict(storeJvmLock, storeLockFile(context.filesDir)) {
        val trimmed = endpoint.trim()
        val now = System.currentTimeMillis()
        val store = loadStoreUnlocked(context.filesDir) { detectSystemLanguage(context) }
        val curSet = store.settings
        if (expectedBinding != null && !curSet.matchesVlessScanBinding(expectedBinding)) {
            return@withCrossProcessLockStrict null
        }
        val updatedSaved = curSet.vlessSavedProfiles.map { prof ->
            if (prof.id == curSet.vlessActiveProfileId) {
                if (viaTunnel) {
                    prof.copy(
                        tunnelCleanEndpoint = trimmed,
                        lastTunnelRttMs = rttMs,
                        lastTunnelScanEpochMs = now
                    )
                } else {
                    prof.copy(
                        cleanEndpoint = trimmed,
                        lastDirectRttMs = rttMs,
                        lastDirectScanEpochMs = now
                    )
                }
            } else {
                prof
            }
        }
        val nextSettings = if (viaTunnel) {
            curSet.copy(
                vlessSavedProfiles = updatedSaved,
                vlessLabTunnelCleanEndpoint = trimmed,
                vlessLastTunnelScanEpochMs = now
            )
        } else {
            curSet.copy(
                vlessSavedProfiles = updatedSaved,
                vlessLabCleanEndpoint = trimmed,
                vlessLastDirectScanEpochMs = now
            )
        }
        val nextStore = store.copy(settings = nextSettings)
        saveStoreUnlocked(context.filesDir, nextStore)
        nextStore
    }

    fun recordVlessPoolSynced(
        context: Context,
        cache: VlessCleanPoolCache
    ): PersistedStore = withCrossProcessLockStrict(storeJvmLock, storeLockFile(context.filesDir)) {
        val store = loadStoreUnlocked(context.filesDir) { detectSystemLanguage(context) }
        val nextSettings = store.settings.copy(
            vlessPoolCachedCount = cache.entries.size,
            vlessPoolTotalSourceCount = cache.totalSourceCount,
            vlessPoolUpdatedAtEpochMs = cache.updatedAtEpochMs
        )
        val nextStore = store.copy(settings = nextSettings)
        saveStoreUnlocked(context.filesDir, nextStore)
        nextStore
    } ?: run {
        warnLockUnavailable(StoreLockPolicy.Stage.WRITE)
        loadStoreUnlocked(context.filesDir) { detectSystemLanguage(context) }
    }

    /**
     * Persists newly verified clean gateway(s) (`ip:port`, or `outer` + `inner` on two-hop
     * protocols) back into the profile so subsequent connects reuse them immediately and
     * shared `aether://` / CLI exports carry the exact hop placement.
     * Respects [ArenaProfile.lockPeerNoRescan] when fixed-endpoint pinning is enabled.
     */
    fun updateProfileGateway(
        context: Context,
        profileId: String,
        newGateway: String,
        outerHop: String = "",
        innerHop: String = ""
    ): Boolean = withCrossProcessLockStrict(storeJvmLock, storeLockFile(context.filesDir)) {
        val cleanSingle = newGateway.substringBefore(" →").trim()
        val cleanOuter = outerHop.trim().ifEmpty { cleanSingle }
        val cleanInner = innerHop.trim()
        if (cleanOuter.isEmpty() && cleanInner.isEmpty()) return@withCrossProcessLockStrict false

        val store = loadStoreUnlocked(context.filesDir) { detectSystemLanguage(context) }
        var changed = false
        val updatedProfiles = store.profiles.map { prof ->
            if (prof.id != profileId || prof.lockPeerNoRescan || prof.protocol.usesStandaloneOverlay) {
                prof
            } else {
                val updatedProf = when {
                    prof.usesWiwClassicEngine() -> {
                        val nextOuter = cleanOuter.ifEmpty { prof.resolvedOuterHop() }
                        val nextInner = cleanInner.ifEmpty { prof.resolvedInnerHop() }
                        prof.copy(
                            protocol = AetherProtocol.GOOL_CLASSIC,
                            wiwOuterPeer = nextOuter,
                            wiwInnerPeer = nextInner,
                            customPeer = "",
                            goolInnerPeer = ""
                        )
                    }
                    prof.protocol == AetherProtocol.GOOL -> {
                        val nextOuter = cleanOuter.ifEmpty { prof.resolvedOuterHop() }
                        val nextInner = cleanInner.ifEmpty { prof.resolvedInnerHop() }
                        prof.copy(
                            customPeer = nextOuter,
                            goolInnerPeer = nextInner,
                            wiwOuterPeer = "",
                            wiwInnerPeer = ""
                        )
                    }
                    prof.protocol == AetherProtocol.MASQUE_IN_MASQUE -> {
                        val nextOuter = cleanOuter.ifEmpty { prof.resolvedOuterHop() }
                        val nextInner = cleanInner.ifEmpty { prof.resolvedInnerHop() }
                        prof.copy(
                            mimOuterPeer = nextOuter,
                            mimInnerPeer = nextInner,
                            customPeer = ""
                        )
                    }
                    else -> {
                        if (cleanOuter.isNotEmpty()) prof.copy(customPeer = cleanOuter) else prof
                    }
                }
                if (updatedProf != prof) {
                    changed = true
                }
                updatedProf
            }
        }
        if (changed) {
            saveStoreUnlocked(context.filesDir, store.copy(profiles = updatedProfiles))
        }
        changed
    } ?: run {
        warnLockUnavailable(StoreLockPolicy.Stage.WRITE)
        false
    }

    internal fun createStarterStore(
        initialLanguage: AppLanguage = AppLanguage.PERSIAN
    ): PersistedStore {
        val isFa = initialLanguage == AppLanguage.PERSIAN
        val p1 = ArenaProfile(
            id = "preset-masque-h3",
            name = if (isFa) "⚡ MASQUE Turbo (پیشنهادی)" else "⚡ MASQUE Turbo (Recommended)",
            protocol = AetherProtocol.MASQUE_H3,
            quicV2Opener = true,
            scanMode = ScanMode.BALANCED,
            ipStack = IpStackMode.AUTO,
            noizeProfile = NoizeProfile.FIREWALL,
            tlsPreset = TlsFingerprintPreset.CHROME_DEFAULT
        )
        val p2 = ArenaProfile(
            id = "preset-masque-h2-frag",
            name = if (isFa) "🛡️ ضد فیلترینگ شدید (HTTP/2 + Fragment)" else "🛡️ Heavy Anti-DPI (HTTP/2 + Fragment)",
            protocol = AetherProtocol.MASQUE_H2,
            scanMode = ScanMode.BALANCED,
            ipStack = IpStackMode.AUTO,
            noizeProfile = NoizeProfile.GFW,
            fragmentEnabled = true,
            fragmentSize = "8-16",
            fragmentDelay = "2-10",
            tlsPreset = TlsFingerprintPreset.CHROME_DEFAULT
        )
        val p3 = ArenaProfile(
            id = "preset-gool",
            name = if (isFa) "🌀 Gool (تغییر IP خروج دو مرحله‌ای)" else "🌀 Gool (Two-Hop Exit Relay)",
            protocol = AetherProtocol.GOOL,
            scanMode = ScanMode.VERIFIED,
            ipStack = IpStackMode.AUTO,
            noizeProfile = NoizeProfile.FIREWALL
        )
        val p4 = ArenaProfile(
            id = "preset-mim",
            name = if (isFa) "🔗 MASQUE-in-MASQUE (دو هاپ مجزا)" else "🔗 MASQUE-in-MASQUE (Dual-Hop)",
            protocol = AetherProtocol.MASQUE_IN_MASQUE,
            scanMode = ScanMode.VERIFIED,
            ipStack = IpStackMode.AUTO,
            noizeProfile = NoizeProfile.FIREWALL
        )
        val p5 = ArenaProfile(
            id = "preset-wireguard",
            name = if (isFa) "🚀 WireGuard خالص (پینگ پایین گیمینگ)" else "🚀 Pure WireGuard (Low-Ping Gaming)",
            protocol = AetherProtocol.WIREGUARD,
            scanMode = ScanMode.BALANCED,
            ipStack = IpStackMode.AUTO,
            noizeProfile = NoizeProfile.BALANCED,
            wgKeepaliveSecs = 15
        )
        val p6 = ArenaProfile(
            id = "preset-gool-classic",
            name = "🧱 Gool Classic (WARP-in-WARP)",
            protocol = AetherProtocol.GOOL_CLASSIC,
            scanMode = ScanMode.BALANCED,
            ipStack = IpStackMode.AUTO,
            noizeProfile = NoizeProfile.AGGRESSIVE
        )
        val p7 = ArenaProfile(
            id = "preset-psiphon-rev",
            name = "🌐 MASQUE → Psiphon CDN",
            protocol = AetherProtocol.MASQUE_H2,
            ipStack = IpStackMode.AUTO,
            psiphonChainMode = PsiphonChainMode.CHAIN_INSIDE_TUNNEL,
            psiphonFrontingMode = "auto",
            fragmentEnabled = true,
            startupSecs = 42
        )
        val p8 = ArenaProfile(
            id = "preset-tor-bridges",
            name = if (isFa) "🧅 شبکه Tor با پل‌های خودکار obfs4" else "🧅 Tor Network (Auto obfs4 Bridges)",
            protocol = AetherProtocol.TOR_ONLY,
            ipStack = IpStackMode.AUTO,
            torBridgeMode = TorBridgeMode.FORCED_BRIDGES,
            startupSecs = 55
        )
        val p9 = createGephLifelinePreset(initialLanguage)

        return PersistedStore(
            activeProfileId = p1.id,
            profiles = listOf(p1, p2, p3, p4, p5, p6, p7, p8, p9),
            settings = GlobalSettings(
                language = initialLanguage,
                languageInitialized = true,
                starterPresetsMigratedToAutoIp = true,
                starterTorPresetMigratedToForcedBridges = true,
                starterGoolAndOverlayBudgetsMigrated = true
            )
        )
    }

    fun createGephLifelinePreset(lang: AppLanguage = AppLanguage.PERSIAN): ArenaProfile {
        val isFa = lang == AppLanguage.PERSIAN
        return ArenaProfile(
            id = "preset-geph5-lifeline",
            name = if (isFa) "🛡️ Geph5 Lifeline (نجات‌بخش شرایط ملی)" else "🛡️ Geph5 Lifeline (Sosistab3 Multi-Front)",
            protocol = AetherProtocol.GEPH_ONLY,
            domesticIrDirect = true
        )
    }
}
