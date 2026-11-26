package com.arena.vpn.shroudly

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The JVM side of `nativeInspectTcpHealth` is three lines long, and every way it can be wrong is
 * silent: a short array is rejected inside JNI after the call, a mistyped order returns
 * plausible-looking numbers under the wrong names, and microseconds read as milliseconds turn a
 * healthy 40ms route into "2,400,000 ms" that no threshold can interpret.
 *
 * So the contract is pinned rather than described: the Kotlin length guard must equal the native
 * one, the documented order must equal the order the JNI function actually writes, and the unit
 * must be the kernel's.
 *
 * These assertions read the C source directly. They fail if either side drifts — which is the
 * point, because nothing at runtime would ever tell us.
 */
class ShroudlyNativeTcpHealthContractTest {

    /**
     * The C source is read from disk, so the path has to hold wherever the test runs.
     *
     * Gradle runs unit tests with the *module* directory as the working directory, so `app/` --
     * a path relative to the repository root resolves nowhere and the test dies with
     * `FileNotFoundException` before asserting anything. An IDE usually runs from the repository
     * root instead. Walking up until the file appears covers both without hard-coding either.
     */
    private val jniSource: String by lazy { repoFile("core/shroudly/jni/shroudly_jni.c").readText() }

    /** The Kotlin side of the same contract, resolved the same way. */
    private val kotlinSource: String by lazy {
        repoFile("app/src/main/java/com/arena/vpn/shroudly/ShroudlyNative.kt").readText()
    }

    private fun repoFile(relative: String): File =
        generateSequence(File("").absoluteFile) { it.parentFile }
            .take(6)
            .map { File(it, relative) }
            .firstOrNull { it.isFile }
            ?: throw IllegalStateException(
                "could not locate $relative from ${File("").absolutePath}; " +
                    "this test reads source files from the repository and cannot run without them"
            )

    /** The `nativeInspectTcpHealth` body, from its JNI export to the following export comment. */
    private val inspectBody: String by lazy {
        val start = jniSource.indexOf("ShroudlyNative_nativeInspectTcpHealth")
        require(start > 0) { "nativeInspectTcpHealth export not found in shroudly_jni.c" }
        // Current branch uses "LN-31:" (without .1); older snapshot used "LN-31.1" — accept both.
        var end = jniSource.indexOf("LN-31", start + 10)
        require(end > start) { "could not bound the nativeInspectTcpHealth body" }
        jniSource.substring(start, end)
    }

    @Test
    fun `native writes six values`() {
        assertTrue(
            "the JNI function must write six longs; the Kotlin guard is sized from this",
            inspectBody.contains("jlong vals[6]") ||
                inspectBody.contains("SetLongArrayRegion(env, jout, 0, 6, vals)")
        )
    }

    @Test
    fun `kotlin guard rejects exactly what native rejects`() {
        // Native: `GetArrayLength(env, jout) < 6` -> JNI_FALSE.
        assertTrue(
            "native must reject arrays shorter than six",
            inspectBody.contains("GetArrayLength(env, jout) < 6")
        )
        // Kotlin must reject the same bound *before* crossing JNI. Both are read from source so
        // the two constants cannot drift apart unnoticed.
        val kt = kotlinSource
        assertTrue(
            "the Kotlin guard must be `outMetrics.size < 6` to match native",
            kt.contains("outMetrics.size < 6")
        )
        assertFalse(
            "the old `size < 4` guard let a short array reach JNI",
            kt.contains("outMetrics.size < 4")
        )
    }

    @Test
    fun `documented order matches the order the native code writes`() {
        // The JNI writes vals[0..5] in this sequence; the KDoc must name them in the same order.
        val assignments = Regex("""vals\[(\d+)]\s*=\s*\(jlong\)h\.(\w+)""")
            .findAll(inspectBody)
            .map { it.groupValues[1].toInt() to it.groupValues[2] }
            .sortedBy { it.first }
            .toList()

        assertEquals(
            "expected six ordered assignments in the JNI body, found $assignments",
            6,
            assignments.size
        )
        assertEquals(
            listOf(
                "unsent_bytes",
                "notsent_bytes",
                "total_retrans",
                "rtt_us",
                "bytes_acked",
                "bytes_received"
            ),
            assignments.map { it.second }
        )

        val kt = kotlinSource
        val documented = listOf(
            "unsentBytes",
            "notsentBytes",
            "totalRetrans",
            "rttMicros",
            "bytesAcked",
            "bytesReceived"
        )
        val docLine = kt.lines().firstOrNull { it.contains("unsentBytes,") }
        requireNotNull(docLine) { "the KDoc must list the six values in order" }
        var cursor = -1
        for (name in documented) {
            val at = docLine.indexOf(name)
            assertTrue("KDoc is missing `$name` in the documented order: $docLine", at > cursor)
            cursor = at
        }
    }

    @Test
    fun `rtt is documented in microseconds because the kernel reports microseconds`() {
        // tcpi_rtt is microseconds; naming it `rttMs` invited a 1000x misreading.
        assertTrue(
            "native must copy tcpi_rtt, which is microseconds",
            inspectBody.contains("h.rtt_us")
        )
        val kt = kotlinSource
        assertTrue("the KDoc must say microseconds", kt.contains("microseconds"))
        assertFalse(
            "a `rttMs` label misstates the unit by 1000x",
            kt.contains("[unsentBytes, bytesAcked, totalRetrans, rttMs]")
        )
    }
}
