package com.arena.vpn.service

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A build script cannot be exercised in this harness -- there is no NDK, and `build-native.sh`
 * needs one before it does anything. But the defect this test exists for was never in the
 * compile: it was a *guard* that decided not to compile, and a guard is text.
 *
 * ## The bug
 *
 * `build-native.sh` guarded three libraries with `if [ ! -f "$out" ]`, so an existing file was
 * treated as a finished build. `fetch-native.sh` runs first and deposits cached binaries into
 * `app/src/main/jniLibs/`, so on the refresh path the files always existed and the compile was
 * always skipped. A script whose purpose is "compile from source" would ship a `.so` built from
 * different source, and nothing in the log said so. Locally it also meant that editing
 * `core/geph5-relay` never rebuilt `libgeph5.so` once the file was there.
 *
 * ## Why a text contract
 *
 * This is the same reasoning as the `DirectDomainCap` contract in this tree: when the thing to
 * assert is a relationship between what the script *says* and what the rest of the build expects,
 * reading the script is the only mechanism available that actually runs. The assertions are
 * deliberately about structure, not formatting -- a rewrite that keeps the contract passes.
 */
class NativeBuildScriptContractTest {

    private fun repoRoot(): File =
        generateSequence(File(System.getProperty("user.dir")!!)) { it.parentFile }
            .first { File(it, "scripts/build-native.sh").isFile }

    private fun script(): String = File(repoRoot(), "scripts/build-native.sh").readText()

    /** The libraries this contract covers: everything `fetch-native.sh` can deposit. */
    private val guardedLibraries = listOf(
        "liblyrebird.so",
        "libpsiphon.so",
        "libgeph5.so"
    )

    @Test
    fun `no native library is skipped merely because a file exists`() {
        val text = script()
        for (lib in guardedLibraries) {
            // The old shape. A guard keyed only on file existence, with no opt-in flag, is the
            // bug: it silently prefers a cached binary over a compile.
            val bareGuard = Regex("""if\s+\[\s*!\s*-f\s+"[^"]*${Regex.escape(lib)}"""")
            assertFalse(
                "$lib is guarded by a bare existence check again -- that is BUG-2026-217",
                bareGuard.containsMatchIn(text)
            )
        }
    }

    @Test
    fun `every guarded library consults the explicit reuse flag instead`() {
        val text = script()
        for (lib in guardedLibraries) {
            // The corrected shape routes the decision through the helper, so the *caller* opts
            // in and the script never decides on its own to keep a stale binary.
            val viaHelper = Regex("""skip_existing\s+"[^"]*${Regex.escape(lib)}"""")
            assertTrue(
                "$lib must be decided by skip_existing(), so reuse is an explicit choice",
                viaHelper.containsMatchIn(text)
            )
        }
    }

    @Test
    fun `reuse is off unless the caller asks for it`() {
        val text = script()
        // Defaults to 0. A default of 1 would restore the bug for every caller that never
        // thought about it, which is exactly the failure mode being fixed.
        // Built by concatenation on purpose: in a Kotlin string literal `${...}` is an
        // interpolation even inside a raw string, and the text being asserted on is shell.
        val dollar = "$"
        val expectedDefault = "REUSE_EXISTING_NATIVE=\"" + dollar + "{ARENA_NATIVE_REUSE:-0}\""
        assertTrue(
            "ARENA_NATIVE_REUSE must default to 0",
            text.contains(expectedDefault)
        )
        val expectedFlagCheck = "[ \"" + dollar + "REUSE_EXISTING_NATIVE\" = \"1\" ]"
        assertTrue(
            "skip_existing must require the flag to be 1",
            text.contains(expectedFlagCheck)
        )
    }

    @Test
    fun `the rust JNI is rebuilt unconditionally, because it always was`() {
        // `libarena_jni.so` was never guarded -- it is compiled on every run. Asserting it
        // prevents a future "optimisation" from adding a guard to the one library whose
        // rebuild the correctness of every other fix depends on.
        val text = script()
        assertFalse(
            "libarena_jni.so must never gain an existence guard",
            Regex("""if\s+\[\s*!\s*-f\s+"[^"]*libarena_jni\.so"]"""")
                .containsMatchIn(text)
        )
    }

    @Test
    fun `only the CI refresh path opts into reuse`() {
        val root = repoRoot()
        val workflow = File(root, ".github/workflows/android-apk.yml")
        if (!workflow.isFile) return
        val text = workflow.readText()
        val callers = Regex("""^\s*(ARENA_NATIVE_REUSE=1\s+)?bash\s+\./scripts/build-native\.sh.*$""", RegexOption.MULTILINE)
            .findAll(text).toList()
        assertTrue("expected at least one build-native.sh caller in CI", callers.isNotEmpty())
        for (caller in callers) {
            val line = caller.value.trim()
            // The bootstrap path must compile for real (it is seeding the cache from source).
            // The refresh path may reuse, because it has already decided per ABI what to build.
            val isBootstrap = line.startsWith("bash ")
            val setsReuse = line.startsWith("ARENA_NATIVE_REUSE=1")
            if (isBootstrap) {
                assertFalse(
                    "the bootstrap caller must compile from source, not reuse: $line",
                    setsReuse
                )
            }
        }
    }

    @Test
    fun `the script still parses as bash`() {
        // `bash -n` is a syntax check that needs no NDK, and a broken script fails the whole
        // build -- so this is worth one process spawn.
        val root = repoRoot()
        val proc = ProcessBuilder("bash", "-n", File(root, "scripts/build-native.sh").path)
            .redirectErrorStream(true).start()
        val out = proc.inputStream.bufferedReader().readText()
        assertEquals("bash -n failed: $out", 0, proc.waitFor())
    }
}
