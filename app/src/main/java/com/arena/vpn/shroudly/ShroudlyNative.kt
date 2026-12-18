package com.arena.vpn.shroudly

import android.content.Context
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipFile
import java.util.zip.CRC32

/**
 * Isolated JNI bridge into `libshroudlycore_jni.so` (`core/shroudly/`, MIT License).
 * Loaded strictly inside the `:vpn` process with 3-stage self-healing APK extraction
 * so Android 14/15+ in-place upgrades never hit stale `nativeLibraryDir` errors.
 */
internal class NativeDesyncPartialSendException(
    message: String,
    cause: Throwable? = null
) : java.net.SocketException(message) {
    init {
        if (cause != null) initCause(cause)
    }
}

object ShroudlyNative {
    private const val LIB_SHORT_NAME = "shroudlycore_jni"
    private const val LIB_FILE_NAME = "libshroudlycore_jni.so"

    @Volatile
    private var loaded = false

    @Volatile
    private var autoLoadAttempted = false

    fun isLoaded(): Boolean = loaded

    /**
     * Ensures `libshroudlycore_jni.so` is loaded even when Direct VLESS runs without starting a
     * `ShroudlyEngineSession` first (`BUG-2026-129`). Avoids repeated `System.loadLibrary` retries
     * on desktop JVM unit-test hosts where Android JNI libraries are absent.
     */
    fun ensureOobReady(): Boolean {
        if (loaded) return true
        synchronized(this) {
            if (loaded) return true
            if (!autoLoadAttempted) {
                autoLoadAttempted = true
                runCatching { ensureLoaded() }
            }
            return loaded
        }
    }

    fun ensureLoaded(context: Context? = null): Result<Unit> = runCatching {
        if (loaded) return@runCatching
        synchronized(this) {
            if (loaded) return@synchronized

            val primaryErr: Throwable? = try {
                System.loadLibrary(LIB_SHORT_NAME)
                loaded = true
                null
            } catch (t: Throwable) {
                t
            }
            if (loaded) return@synchronized

            var directErr: Throwable? = null
            if (context != null) {
                val directSo = File(context.applicationInfo.nativeLibraryDir, LIB_FILE_NAME)
                if (directSo.isFile && directSo.length() > 0L) {
                    try {
                        System.load(directSo.absolutePath)
                        loaded = true
                        return@synchronized
                    } catch (t: Throwable) {
                        directErr = t
                    }
                }

                val extractedSo = runCatching { extractFromInstalledApks(context) }.getOrNull()
                if (extractedSo != null && extractedSo.isFile && extractedSo.length() > 0L) {
                    System.load(extractedSo.absolutePath)
                    loaded = true
                    return@synchronized
                }
            }

            val detail = (directErr ?: primaryErr)?.message ?: "$LIB_FILE_NAME failed to load"
            throw UnsatisfiedLinkError("Shroudly native engine unavailable: $detail")
        }
    }

    private fun extractFromInstalledApks(context: Context): File? {
        val appInfo = context.applicationInfo
        val apks = buildList {
            if (!appInfo.sourceDir.isNullOrBlank()) add(File(appInfo.sourceDir))
            appInfo.splitSourceDirs?.forEach { if (it.isNotBlank()) add(File(it)) }
        }.filter { it.isFile }

        for (abi in Build.SUPPORTED_ABIS) {
            val zipEntryName = "lib/$abi/$LIB_FILE_NAME"
            for (apk in apks) {
                ZipFile(apk).use { zip ->
                    val entry = zip.getEntry(zipEntryName) ?: return@use
                    if (entry.size <= 0L) return@use
                    val outDir = File(context.codeCacheDir, "arena_shroudly_native/$abi").apply { mkdirs() }
                    val outFile = File(outDir, LIB_FILE_NAME)
                    if (!matchesInstalledEntry(outFile, entry.size, entry.crc)) {
                        val tmp = File(outDir, "$LIB_FILE_NAME.tmp")
                        if (tmp.exists()) {
                            tmp.setWritable(true, true)
                            tmp.delete()
                        }
                        zip.getInputStream(entry).use { input ->
                            FileOutputStream(tmp).use { output -> input.copyTo(output) }
                        }
                        check(matchesInstalledEntry(tmp, entry.size, entry.crc)) {
                            "Extracted Shroudly library does not match installed APK entry"
                        }
                        if (outFile.exists()) {
                            outFile.setWritable(true, true)
                            outFile.delete()
                        }
                        if (!tmp.renameTo(outFile)) {
                            tmp.copyTo(outFile, overwrite = true)
                            tmp.delete()
                        }
                    }
                    // Android 14/15+ Safer Dynamic Code Loading requires read-only (0500)
                    outFile.setWritable(false, false)
                    outFile.setReadable(true, true)
                    outFile.setExecutable(true, true)
                    return outFile
                }
            }
        }
        return null
    }

    /** Freshness/integrity against an installed APK entry, not a signature/authenticity check. */
    internal fun matchesInstalledEntry(file: File, size: Long, crc: Long): Boolean {
        if (size <= 0L || crc < 0L || !file.isFile || file.length() != size) return false
        return runCatching {
            val checksum = CRC32()
            file.inputStream().buffered().use { input ->
                val bytes = ByteArray(8192)
                while (true) {
                    val count = input.read(bytes)
                    if (count < 0) break
                    checksum.update(bytes, 0, count)
                }
            }
            checksum.value == crc
        }.getOrDefault(false)
    }

    @JvmStatic
    external fun nativeRun(args: Array<String>, cmdFd: Int, eventFd: Int): Int

    @JvmStatic
    external fun nativeIsBusy(): Boolean

    @JvmStatic
    external fun nativeVersion(): String

    @JvmStatic
    external fun nativeWsXorMask(buf: ByteArray, offset: Int, length: Int, mask32: Int)

    @JvmStatic
    external fun nativeInspectTcpHealth(fd: Int, outMetrics: LongArray): Boolean

    /* ── LN-31: the embedded desync engine ─────────────────────────────────
     *
     * desync.c / strategy.c / proto.c have been linked into this .so all along;
     * these calls are what makes them reachable from the VLESS engine, so its
     * first flight can use Shroudly's 37 presets and custom DSL instead of the
     * two hard-coded splits it had. The MSS helper also applies the selected
     * strategy's TCP_MAXSEG before a fresh direct socket connects.
     *
     * These calls hold no engine state, so they are safe to call while nativeRun is
     * driving a Shroudly engine: a VLESS socket and a Shroudly engine are
     * independent, and the busy flag is untouched.
     */

    /** How many built-in presets exist, straight from strategy.c's table. */
    @JvmStatic
    external fun nativeDesyncPresetCount(): Int

    /** Technique name for a preset index, or null when out of range. */
    @JvmStatic
    external fun nativeDesyncPresetName(index: Int): String?

    /** Native strategy.c ladder order, comma-separated, including its ECH-specific front. */
    @JvmStatic
    external fun nativeDesyncPresetOrder(echPresent: Boolean): String?

    /** True when `dsl` parses as a strategy, i.e. the engine can apply it. */
    @JvmStatic
    external fun nativeDesyncValidate(dsl: String): Boolean

    /**
     * Send the first flight of [buf] on the connected socket [fd], with the
     * technique applied, consuming [length] bytes from [offset].
     *
     * [preset] is an index from [nativeDesyncPresetCount], or -1 to use [dsl].
     *
     * Returns the payload length on success, or -1 (bad argument), -2 (the
     * strategy did not parse) or -3 (the send failed, possibly AFTER a partial send;
     * close the connection and NEVER fall back/replay on that socket). The bytes are NOT
     * modified in the caller's array: the native side copies them, so a failed
     * send leaves [buf] as it was and a strategy that needs extra room for TLS
     * record fragments cannot overrun it.
     */
    @JvmStatic
    external fun nativeDesyncFirst(
        fd: Int,
        buf: ByteArray,
        offset: Int,
        length: Int,
        preset: Int,
        dsl: String?
    ): Int

    /** Full-cover transaction; negative results MUST close the socket, never fall back. */
    @JvmStatic
    external fun nativeVlessDeception(fd: Int, hello: ByteArray, dsl: String, fakeSni: String, fakeTtl: Int): Int

    fun sendVlessDeception(socket: java.net.Socket, hello: ByteArray, dsl: String, fakeSni: String, fakeTtl: Int) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || !ensureOobReady()) {
            runCatching { socket.close() }
            throw java.net.SocketException("VLESS deception requires API 29+ and its native backend; no fallback was sent")
        }
        val pfd = try {
            android.os.ParcelFileDescriptor.fromSocket(socket)
                ?: throw java.net.SocketException("VLESS deception descriptor unavailable; no fallback was sent")
        } catch (error: Throwable) {
            runCatching { socket.close() }
            if (error is java.net.SocketException) throw error
            throw java.net.SocketException("VLESS deception descriptor unavailable: ${error.message}; no fallback was sent").apply { initCause(error) }
        }
        val localPeer = isPrivateDeceptionPeer(socket)
        val result = try {
            nativeVlessDeception(pfd.fd, hello, dsl, fakeSni, fakeTtl)
        } catch (error: Throwable) {
            runCatching { socket.close() }
            throw java.net.SocketException("VLESS deception native call unavailable: ${error.message}; no fallback was sent").apply { initCause(error) }
        } finally { runCatching { pfd.close() } }
        if (result != hello.size) {
            runCatching { socket.close() }
            throw java.net.SocketException(deceptionFailureMessage(result, dsl, localPeer))
        }
    }

    private fun isPrivateDeceptionPeer(socket: java.net.Socket): Boolean {
        val address = runCatching { socket.inetAddress }.getOrNull() ?: return false
        if (address.isLoopbackAddress || address.isSiteLocalAddress || address.isLinkLocalAddress || address.isAnyLocalAddress) return true
        val b = address.address
        if (b.size == 16 && (b[0].toInt() and 0xfe) == 0xfc) return true // IPv6 ULA
        return b.size == 16 && b.take(10).all { it == 0.toByte() } && b[10] == 0xff.toByte() && b[11] == 0xff.toByte() &&
            ((b[12].toInt() and 255) in setOf(0, 10, 127) || ((b[12].toInt() and 255) == 192 && (b[13].toInt() and 255) == 168) ||
                ((b[12].toInt() and 255) == 172 && (b[13].toInt() and 255) in 16..31) ||
                ((b[12].toInt() and 255) == 169 && (b[13].toInt() and 255) == 254))
    }

    internal fun deceptionFailureMessage(result: Int, dsl: String, localPeer: Boolean = false): String = when (result) {
        -2 -> "VLESS deception failed (-2): unsupported recipe (only fake/split/mss), invalid/incomplete TLS ClientHello/SNI, or cover colliding with wire SNI; no fallback was sent"
        -1 -> when {
            localPeer && !Regex("(?i)fake\\s*\\([^)]*\\bmd5\\b").containsMatchIn(dsl) ->
                "VLESS deception backend refused (-1): TTL-only cover is unsafe on a private/loopback peer; no fallback was sent"
            Regex("(?i)fake\\s*\\([^)]*\\bmd5\\b").containsMatchIn(dsl) ->
                "VLESS deception backend refused (-1): TCP_MD5SIG or pipe/vmsplice unavailable; no fallback was sent"
            else -> "VLESS deception backend refused (-1): pipe/vmsplice or socket option unavailable; no fallback was sent"
        }
        -3 -> "VLESS deception failed (-3): native send/drain/restore failed after queueing (possibly partial); connection closed, never replayed"
        else -> "VLESS deception returned unexpected native result ($result); connection closed, never replayed"
    }

    /** Per-send decoy settings; never mutates the independent Shroudly engine configuration. */
    @JvmStatic
    external fun nativeDesyncFirstConfigured(
        fd: Int, buf: ByteArray, offset: Int, length: Int, preset: Int, dsl: String?,
        fakeSni: String, fakeTtl: Int
    ): Int

    /**
     * Apply the selected strategy's OP_MSS as TCP_MAXSEG on a fresh socket,
     * before its SYN is sent. Returns the effective MSS, 0 when no MSS op is
     * configured, or a negative value when the native option is unavailable.
     */
    @JvmStatic
    external fun nativeDesyncSetMssBeforeConnect(fd: Int, preset: Int, dsl: String?): Int

    @JvmStatic
    external fun nativeSendTcpOobSegment(
        fd: Int,
        buf: ByteArray,
        offset: Int,
        length: Int,
        urgentByte: Int
    ): Int

    /**
     * Sends `buf[offset .. offset + length)` + appended `urgentByte` (`0x00`) in ONE kernel
     * `send(..., MSG_OOB)` call (`TH_URG=1` on the actual payload segment, matching `oob.0,0`)
     * when native JNI is loaded, or falls back cleanly to `write + sendUrgentData` on JVM tests
     * and legacy API < 29 devices where `ParcelFileDescriptor.fromSocket` did not `dup(fd)`.
     */
    fun sendSocketOobSegment(
        socket: java.net.Socket,
        buf: ByteArray,
        offset: Int,
        length: Int,
        urgentByte: Int = 0x00
    ): Boolean {
        if (length < 0 || offset < 0 || offset > buf.size || length > buf.size - offset) return false
        if (ensureOobReady() && length <= 4094 && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val sentViaJni = runCatching {
                android.os.ParcelFileDescriptor.fromSocket(socket)?.use { pfd ->
                    val sent = nativeSendTcpOobSegment(pfd.fd, buf, offset, length, urgentByte)
                    sent == length
                } ?: false
            }.getOrDefault(false)
            if (sentViaJni) return true
        }
        return runCatching {
            val out = socket.getOutputStream()
            if (length > 0) out.write(buf, offset, length)
            socket.sendUrgentData(urgentByte and 0xff)
            out.flush()
            true
        }.getOrDefault(false)
    }

    /* ── LN-31: the embedded desync engine ─────────────────────────────────
     *
     * Sends the first flight with a Shroudly technique applied. If the native
     * library or descriptor is unavailable before any send, this method returns
     * false so the caller can choose its classic fallback. If a native send may
     * be partial, the socket is closed and the caller must never replay it.
     */

    /** How many built-in presets the engine has, or 0 when native is absent. */
    fun desyncPresetCount(): Int =
        if (!loaded) 0 else runCatching { nativeDesyncPresetCount() }.getOrDefault(0)

    /** Technique name for a preset index, or null when out of range/unavailable. */
    fun desyncPresetName(index: Int): String? =
        if (!loaded) null else runCatching { nativeDesyncPresetName(index) }.getOrNull()

    /**
     * Returns Shroudly's own strategy ladder order. It lives in native code because the ECH-aware
     * front is part of `strategy_ladder_order()`; the VLESS Auto learner must not maintain a second,
     * drifting copy of that policy.
     */
    fun desyncPresetOrder(echPresent: Boolean): IntArray {
        if (!ensureOobReady()) return IntArray(0)
        val count = desyncPresetCount()
        if (count <= 0) return IntArray(0)
        val parsed = runCatching { nativeDesyncPresetOrder(echPresent) }
            .getOrNull()
            ?.split(',')
            ?.mapNotNull { it.trim().toIntOrNull() }
            ?.filter { it in 0 until count }
            ?.distinct()
            .orEmpty()
        val expected = (0 until count).toSet()
        return if (parsed.size == count && parsed.toSet() == expected) parsed.toIntArray() else IntArray(0)
    }

    /** True when `dsl` is a strategy the engine can apply. */
    fun desyncValidate(dsl: String): Boolean =
        loaded && runCatching { nativeDesyncValidate(dsl) }.getOrDefault(false)

    // ── LN-31.1 compatibility shims for restored EmbeddedDesync ─────────────────────
    // Old EmbeddedDesync (49f0e5d) used these names; current engine renamed them.
    // Keep them as thin wrappers so both the new VlessDesyncAutoMemory and the
    // restored EmbeddedDesync can coexist without duplicating native code.
    /** DSL string equivalent to native preset `index`, or null when native is unavailable. */
    fun desyncPresetSpec(index: Int): String? {
        if (index < 0 || !ensureOobReady()) return null
        // New engine exposes preset name via nativeDesyncPresetName; it is the same DSL.
        return runCatching { nativeDesyncPresetName(index) }.getOrNull()
    }

    /**
     * Fills [out] with the preset indices in the order `AUTO` should try them, and returns how
     * many were written. Compatibility wrapper over new [desyncPresetOrder] which returns IntArray.
     */
    fun desyncLadderOrder(echPresent: Boolean, out: LongArray): Int {
        if (out.isEmpty()) return 0
        if (!ensureOobReady()) return 0
        val order = desyncPresetOrder(echPresent)
        if (order.isEmpty()) return 0
        val n = minOf(order.size, out.size)
        for (i in 0 until n) out[i] = order[i].toLong()
        return n
    }

    /** Sanity probe used by the engine's startup self-check; never throws. */
    fun desyncBridgeAvailable(): Boolean =
        ensureOobReady() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            runCatching { nativeDesyncPresetCount() >= 0 }.getOrDefault(false)

    /**
     * Apply the configured OP_MSS to a fresh, already-bound TCP socket before
     * connect(). Binding creates the OS descriptor while keeping the TCP
     * handshake pending. This is an optional technique: unsupported Android versions,
     * native-load failures, or a rejected kernel option return a negative value
     * so the caller can continue with the ordinary connection path.
     *
     * The native side parses the same preset/DSL as [sendDesyncFirstFlight],
     * avoiding a second Kotlin implementation of Shroudly's strategy grammar.
     */
    fun applyDesyncMssBeforeConnect(
        socket: java.net.Socket,
        preset: Int,
        dsl: String? = null
    ): Int {
        if (preset < 0 && dsl.isNullOrBlank()) return 0
        if (socket.isClosed || socket.isConnected || !socket.isBound) return -1
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || !ensureOobReady()) return -1
        return runCatching {
            android.os.ParcelFileDescriptor.fromSocket(socket)?.use { pfd ->
                nativeDesyncSetMssBeforeConnect(pfd.fd, preset, dsl)
            } ?: -1
        }.getOrDefault(-1)
    }

    /**
     * Write `buf[offset .. offset+length)` on `socket`, applying the embedded
     * desync technique to that first flight.
     *
     * `preset` is a preset index, or -1 to use `dsl`. Returns true when the
     * native path sent it. On false the caller may safely use its fallback --
     * nothing has been sent, and the caller's array is untouched. A potentially
     * partial native send closes the socket and throws SocketException: never replay.
     *
     * Gated on API 29+ and on the native library being loaded, for the same
     * reason [sendSocketOobSegment] is: `ParcelFileDescriptor.fromSocket` only
     * returns a usable descriptor there.
     */
    fun sendDesyncFirstFlight(
        socket: java.net.Socket,
        buf: ByteArray,
        offset: Int,
        length: Int,
        preset: Int,
        dsl: String? = null,
        fakeSni: String? = null,
        fakeTtl: Int = 0
    ): Boolean {
        /* ensureOobReady(), not `loaded`: in Direct VLESS the library is not
         * loaded until something asks for it (BUG-2026-129), so testing the
         * flag alone would make this path return false forever on the very
         * topology LN-31 exists for. The OOB path below already does it this
         * way. */
        if (!ensureOobReady() || length <= 0 || offset < 0) return false
        if (offset > buf.size || length > buf.size - offset) return false
        if (preset < 0 && dsl.isNullOrBlank()) return false
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        /* A loopback peer (the local test harness, or the SNI forwarder) has no
         * DPI in front of it, so the technique is pure cost there and some
         * strategies (fake packets, low TTL) are actively wrong on lo. */
        if (runCatching { socket.inetAddress?.isLoopbackAddress == true }.getOrDefault(true)) return false
        val pfd = runCatching { android.os.ParcelFileDescriptor.fromSocket(socket) }.getOrNull() ?: return false
        val sent = try {
            if (fakeSni == null) nativeDesyncFirst(pfd.fd, buf, offset, length, preset, dsl)
            else nativeDesyncFirstConfigured(pfd.fd, buf, offset, length, preset, dsl, fakeSni, fakeTtl)
        } catch (_: UnsatisfiedLinkError) {
            return false // symbol unavailable; native send was not entered
        } catch (error: Throwable) {
            // Once a JNI send call has started, an exception does not tell us how many
            // bytes reached TCP. Treat it as possibly partial: close, never replay.
            runCatching { socket.close() }
            throw NativeDesyncPartialSendException(
                "Native first-flight call failed; connection must not be replayed",
                error
            )
        } finally {
            // A descriptor-close failure AFTER a send must not turn success into replay.
            runCatching { pfd.close() }
        }
        return try {
            desyncSendResult(sent, length)
        } catch (error: NativeDesyncPartialSendException) {
            runCatching { socket.close() }
            throw error
        }
    }

    internal fun desyncSendResult(sent: Int, expected: Int): Boolean {
        return when (sent) {
            expected -> true
            -1, -2 -> false // bridge guards ran before the send
            else -> throw NativeDesyncPartialSendException(
                "Native first-flight send failed; connection must not be replayed"
            )
        }
    }

    /**
     * Queries Linux `SIOCOUTQ` + `TCP_INFO` on a raw socket descriptor when
     * native `libshroudly.so` is loaded. Values are in microseconds where the
     * kernel reports them as such (tcpi_rtt).
     * `outMetrics` receives `[unsentBytes, notsentBytes, totalRetrans, rttMicros, bytesAcked, bytesReceived]` (6 values).
     */
    fun inspectTcpHealth(fd: Int, outMetrics: LongArray): Boolean {
        if (fd < 0 || outMetrics.size < 6 || !loaded) return false
        return runCatching { nativeInspectTcpHealth(fd, outMetrics) }.getOrDefault(false)
    }

    /**
     * Masks/unmasks a WebSocket payload slice in-place using a zero-allocation 4-byte unrolled
     * loop (avoids JNI boundary transitions & ART GC array pinning under concurrent streams).
     */
    fun wsXorMask(buf: ByteArray, offset: Int, length: Int, maskKey: ByteArray) {
        if (length <= 0 || maskKey.size < 4) return
        // Subtraction after checking offset avoids Int overflow in offset + length.
        if (offset < 0 || offset > buf.size || length > buf.size - offset) return
        val m0 = maskKey[0].toInt()
        val m1 = maskKey[1].toInt()
        val m2 = maskKey[2].toInt()
        val m3 = maskKey[3].toInt()
        var i = 0
        val limit4 = length - 3
        while (i < limit4) {
            val base = offset + i
            buf[base] = (buf[base].toInt() xor m0).toByte()
            buf[base + 1] = (buf[base + 1].toInt() xor m1).toByte()
            buf[base + 2] = (buf[base + 2].toInt() xor m2).toByte()
            buf[base + 3] = (buf[base + 3].toInt() xor m3).toByte()
            i += 4
        }
        while (i < length) {
            val idx = offset + i
            buf[idx] = (buf[idx].toInt() xor maskKey[i and 3].toInt()).toByte()
            i++
        }
    }
}
