package com.arena.vpn.core

import android.content.Context
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipFile

/**
 * JNI bridge into rust/arena-jni (libarena_jni.so), which embeds TGIR0/Aether (main, 52e295cb8e7999808fd971a109df711d9fa210b8).
 * Loaded exclusively inside the :vpn process to keep the UI process feather-light.
 *
 * Includes a self-healing 3-stage native loader (ReLinker pattern):
 *  1) Standard Bionic `System.loadLibrary("arena_jni")`
 *  2) Direct `System.load` from `applicationInfo.nativeLibraryDir`
 *  3) Self-healing extraction directly from installed APK / split APKs into `codeCacheDir`
 *     with Android 14/15+ Safer Dynamic Code Loading read-only (`0500`) permissions, plus
 *     exact ABI / missing-library diagnostics if the APK was built without `jniLibs`.
 */
object ArenaNative {
    private val COMPANION_BINARIES = listOf(
        "libarena_jni.so",
        "libshroudlycore_jni.so",
        "libhev-socks5-tunnel.so",
        "liblyrebird.so",
        "libpsiphon.so"
    )

    @Volatile
    private var loaded = false

    @Volatile
    private var activeNativeLibDir: String = ""

    fun resolvedLibraryDir(context: Context): String {
        return activeNativeLibDir.ifBlank { context.applicationInfo.nativeLibraryDir }
    }

    fun ensureLoaded(context: Context? = null): Result<String> = runCatching {
        if (loaded) {
            return@runCatching activeNativeLibDir.ifBlank {
                context?.applicationInfo?.nativeLibraryDir.orEmpty()
            }
        }
        synchronized(this) {
            if (loaded) {
                return@synchronized activeNativeLibDir.ifBlank {
                    context?.applicationInfo?.nativeLibraryDir.orEmpty()
                }
            }

            // Stage 1: Fast standard Bionic System.loadLibrary
            val primaryErr: Throwable? = try {
                System.loadLibrary("arena_jni")
                loaded = true
                null
            } catch (t: Throwable) {
                t
            }

            if (loaded) {
                if (context != null) {
                    val sysLibDir = context.applicationInfo.nativeLibraryDir
                    val companionsPresent = File(sysLibDir, "liblyrebird.so").isFile &&
                        File(sysLibDir, "libpsiphon.so").isFile
                    activeNativeLibDir = if (companionsPresent) {
                        sysLibDir
                    } else {
                        extractFromInstalledApks(context)?.absolutePath ?: sysLibDir
                    }
                }
                return@synchronized activeNativeLibDir
            }

            // Stage 2: Direct path load from applicationInfo.nativeLibraryDir
            var directErr: Throwable? = null
            if (context != null) {
                val directSo = File(context.applicationInfo.nativeLibraryDir, "libarena_jni.so")
                if (directSo.isFile && directSo.length() > 0L) {
                    try {
                        System.load(directSo.absolutePath)
                        loaded = true
                        activeNativeLibDir = context.applicationInfo.nativeLibraryDir
                        return@synchronized activeNativeLibDir
                    } catch (t: Throwable) {
                        directErr = t
                    }
                }
            }

            // Stage 3: Self-healing extraction from base.apk / split APKs (fixes Android
            // PackageManager stale nativeLibraryDir after in-place APK upgrades over :vpn)
            if (context != null) {
                val inspection = inspectInstalledApks(context)
                if (inspection.matchedAbi != null) {
                    var extractErr: Throwable? = null
                    val extractedDir = try {
                        extractFromInstalledApks(context, inspection.matchedAbi)
                    } catch (t: Throwable) {
                        extractErr = t
                        null
                    }
                    val extractedSo = extractedDir?.let { File(it, "libarena_jni.so") }
                    if (extractedSo != null && extractedSo.isFile && extractedSo.length() > 0L) {
                        try {
                            System.load(extractedSo.absolutePath)
                            loaded = true
                            activeNativeLibDir = extractedDir.absolutePath
                            return@synchronized activeNativeLibDir
                        } catch (t: Throwable) {
                            extractErr = t
                        }
                    }
                    val rootDetail = (extractErr ?: directErr ?: primaryErr)?.message ?: "dlopen failed"
                    throw UnsatisfiedLinkError("Native engine unavailable ($rootDetail)")
                }

                val deviceAbis = Build.SUPPORTED_ABIS.joinToString(", ")
                if (inspection.packagedAbis.isEmpty()) {
                    throw UnsatisfiedLinkError(
                        "Native engine unavailable: فایل libarena_jni.so داخل APK وجود ندارد " +
                            "(بیلد بدون اجرای scripts/build-native.sh انجام شده است؛ نسخه کامل را از بخش Releases نصب کنید)."
                    )
                } else {
                    val preferredAbi = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"
                    val apkAbis = inspection.packagedAbis.joinToString(", ")
                    throw UnsatisfiedLinkError(
                        "Native engine unavailable: معماری APK نصب‌شده ($apkAbis) با پردازنده گوشی ($deviceAbis) همخوانی ندارد؛ " +
                            "فایل Arena-$preferredAbi-release.apk یا Arena-universal-release.apk را نصب کنید."
                    )
                }
            }

            val fallbackDetail = (directErr ?: primaryErr)?.message ?: "libarena_jni.so failed to load"
            throw UnsatisfiedLinkError("Native engine unavailable: $fallbackDetail")
        }
    }

    private data class ApkAbiInspection(
        val packagedAbis: Set<String>,
        val matchedAbi: String?
    )

    private fun installedApkFiles(context: Context): List<File> {
        val appInfo = context.applicationInfo
        return buildList {
            if (!appInfo.sourceDir.isNullOrBlank()) add(File(appInfo.sourceDir))
            appInfo.splitSourceDirs?.forEach { path ->
                if (path.isNotBlank()) add(File(path))
            }
        }.filter { it.isFile }
    }

    private fun inspectInstalledApks(context: Context): ApkAbiInspection {
        val foundAbis = linkedSetOf<String>()
        for (apk in installedApkFiles(context)) {
            runCatching {
                ZipFile(apk).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        val name = entry.name
                        if (!entry.isDirectory &&
                            name.startsWith("lib/") &&
                            name.endsWith("/libarena_jni.so") &&
                            entry.size > 0L
                        ) {
                            val abi = name.removePrefix("lib/").removeSuffix("/libarena_jni.so")
                            if (abi.isNotBlank() && '/' !in abi) {
                                foundAbis.add(abi)
                            }
                        }
                    }
                }
            }
        }
        val matched = Build.SUPPORTED_ABIS.firstOrNull { it in foundAbis }
        return ApkAbiInspection(packagedAbis = foundAbis, matchedAbi = matched)
    }

    private fun extractFromInstalledApks(
        context: Context,
        explicitAbi: String? = null
    ): File? {
        val targetAbi = explicitAbi ?: inspectInstalledApks(context).matchedAbi ?: return null
        val apkFiles = installedApkFiles(context)
        if (apkFiles.isEmpty()) return null

        val stampHash = java.lang.Long.toHexString(
            apkFiles.fold(0L) { acc, f -> (acc * 31L) xor f.length() xor f.lastModified() }
        )
        val baseCache = context.codeCacheDir ?: context.filesDir
        val targetDir = File(baseCache, "arena-jni-$targetAbi-$stampHash")

        // Prune obsolete extracted native directories from earlier versions
        baseCache.listFiles()?.forEach { child ->
            if (child.isDirectory &&
                child.name.startsWith("arena-jni-") &&
                child.name != targetDir.name
            ) {
                runCatching { child.deleteRecursively() }
            }
        }

        if (!targetDir.exists()) {
            targetDir.mkdirs()
        }
        targetDir.setReadable(true, true)
        targetDir.setWritable(true, true)
        targetDir.setExecutable(true, true)

        for (soName in COMPANION_BINARIES) {
            val entryPath = "lib/$targetAbi/$soName"
            for (apk in apkFiles) {
                val extracted = runCatching {
                    ZipFile(apk).use { zip ->
                        val entry = zip.getEntry(entryPath) ?: return@use false
                        if (entry.size <= 0L) return@use false
                        val destFile = File(targetDir, soName)
                        if (destFile.isFile && destFile.length() == entry.size) {
                            destFile.setReadable(true, false)
                            destFile.setExecutable(true, false)
                            destFile.setWritable(false, false)
                            return@use true
                        }
                        if (destFile.exists()) {
                            destFile.setWritable(true, true)
                            destFile.delete()
                        }
                        val tmpFile = File(targetDir, "$soName.tmp")
                        if (tmpFile.exists()) {
                            tmpFile.setWritable(true, true)
                            tmpFile.delete()
                        }
                        zip.getInputStream(entry).use { input ->
                            FileOutputStream(tmpFile).use { output ->
                                input.copyTo(output, bufferSize = 64 * 1024)
                                output.fd.sync()
                            }
                        }
                        if (!tmpFile.renameTo(destFile)) {
                            tmpFile.copyTo(destFile, overwrite = true)
                            tmpFile.delete()
                        }
                        // Android 14/15+ (targetSdk 35) Safer Dynamic Code Loading requires read-only DCL files
                        destFile.setReadable(true, false)
                        destFile.setExecutable(true, false)
                        destFile.setWritable(false, false)
                        true
                    }
                }.getOrDefault(false)
                if (extracted) break
            }
        }
        return targetDir
    }

    external fun nativeInit(filesDir: String, cacheDir: String, nativeLibDir: String): String
    external fun nativeSetProtectCallback(service: android.net.VpnService?): Boolean
    external fun nativeSetLogLevel(level: String)
    external fun nativeStartCore(argsJson: String): String
    external fun nativePollJob(jobId: Long): String
    external fun nativeCancelJob(jobId: Long): String
    external fun nativeFreeJob(jobId: Long): String

    /**
     * Blocks (off the main thread) until the core task of [jobId] is over or [timeoutMs] elapses.
     *
     * Reply: `{"ok":true,"job":<id>,"known":<bool>,"finished":<bool>,"waited_ms":<n>}`.
     * `known == false` means the registry had no such job, so there is nothing left to wait for.
     *
     * Requires a `libarena_jni.so` built together with this class; older libraries lack the
     * symbol, so callers must tolerate `UnsatisfiedLinkError` (`BUG-2026-037`).
     */
    external fun nativeAwaitJobExit(jobId: Long, timeoutMs: Long): String
    external fun nativeGetSessionSnapshot(jobId: Long): String
    external fun nativeGetTelemetry(): String
    external fun nativeFetchLogs(sinceSeq: Long, maxLevel: Int): String
    external fun nativeClearLogs()
    external fun nativeProbeExit(socksAddr: String): String
    /**
     * Runs the native diagnosis. [volumeProbe] adds the 64 KiB upload probe, which
     * is the only way to see a network that passes the handshake and kills the
     * transfer; it costs that 64 KiB, so the automatic path leaves it off and the
     * user-initiated one turns it on.
     */
    external fun nativeDiagnoseNetwork(timeoutMs: Int, volumeProbe: Boolean): String
    external fun nativeStartSmartScan(deepMode: Boolean): String
    external fun nativePollSmartScan(): String
    external fun nativeCancelSmartScan()

    // LN-21: BoringSSL 5.3.0 TLS 1.3 ECH bridge for VLESS-WS (0% fdsan risk, full retry_configs recovery)
    external fun nativeCheckEchConfigList(echConfigBase64: String): Boolean
    external fun nativeConnectVlessEchBridge(
        wirePort: Int,
        sniHost: String,
        echConfigBase64: String,
        timeoutMs: Int
    ): String

    fun isLibraryLoaded(): Boolean = loaded

    fun isValidOfferableEchConfig(echConfigBase64: String): Boolean {
        if (!loaded || echConfigBase64.isBlank()) return false
        return runCatching { nativeCheckEchConfigList(echConfigBase64.trim()) }.getOrDefault(false)
    }

    fun connectVlessEchBridgeSafe(
        wirePort: Int,
        sniHost: String,
        echConfigBase64: String,
        timeoutMs: Int
    ): String? {
        if (!loaded || wirePort !in 1..65535 || echConfigBase64.isBlank()) return null
        return runCatching {
            nativeConnectVlessEchBridge(wirePort, sniHost, echConfigBase64.trim(), timeoutMs)
        }.getOrNull()
    }

    // Zero Trust enrollment FFI bindings
    external fun nativeTeamRequestCode(payloadJson: String): String
    external fun nativeTeamResendCode(sessionId: Long): String
    external fun nativeTeamSubmitCode(sessionId: Long, code: String): String
    external fun nativeTeamSignIn(payloadJson: String): String
    external fun nativeTeamSetToken(token: String): String
    external fun nativeTeamClearToken(): String
    external fun nativeTeamFreeSession(sessionId: Long): String
}
