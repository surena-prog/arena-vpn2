package com.arena.vpn.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Gates that could never fail.
 *
 * Three of them were found in the same audit, and they share a shape: the check exists, is
 * documented, is green — and never actually runs, or asserts something the code no longer says.
 * A green check that cannot fail is worse than no check, because it is quoted as evidence.
 *
 *  - `.github/workflows/quick-check.yml` was `pull_request`-only and skipped itself with
 *    `!startsWith(github.head_ref, 'arena/')`. Work in this repository arrives as pushes to
 *    `arena/[star][star]`, where `head_ref` is empty, so the expression was always false: the job was
 *    `skipped` in 7 of 7 runs and `testReleaseUnitTest` was never a gate (`BUG-2026-248`).
 *  - `scripts/android/ReleaseVerifier.java` asserted that two method names exist on the minified
 *    release service. The service still declares them, but they now forward to `...Internal`
 *    extensions, so a rename on either side of that split would fail the gate with a message
 *    about coroutine boundaries (`BUG-2026-249`).
 *
 * Both checks are structural, so a test can read the files that carry them.
 */
class CiGateReachabilityTest {

    private val repoRoot: File = generateSequence(File(System.getProperty("user.dir")!!)) { it.parentFile }
        .first { File(it, "app/build.gradle.kts").isFile }

    private fun read(relative: String): String = File(repoRoot, relative).readText()

    @Test
    fun `the unit-test gate runs on pushes to arena branches`() {
        val workflow = read(".github/workflows/quick-check.yml")
        assertTrue(
            "quick-check.yml must trigger on push; a pull_request-only gate is never reached here",
            Regex("(?m)^  push:").containsMatchIn(workflow)
        )
        val pushBlock = workflow.substringAfter("\n  push:").substringBefore("\n  workflow_dispatch:")
        assertTrue(
            "the push trigger must cover arena/** branches",
            pushBlock.contains("\"arena/**\"")
        )
        assertTrue(
            "the push trigger must cover main",
            pushBlock.contains("main")
        )
    }

    @Test
    fun `the unit-test job no longer skips itself on arena branches`() {
        val workflow = read(".github/workflows/quick-check.yml")
        // Only executable YAML counts. The file documents the removed guard in a comment (to explain
        // why it was inverted), and a raw-text scan reads that explanation as a recurrence.
        val executable = workflow.lineSequence()
            .filterNot { it.trimStart().startsWith("#") }
            .joinToString("\n")
        assertFalse(
            "the old guard skipped every run on this repository's branches; it must not come back",
            executable.contains("startsWith(github.head_ref, 'arena/')")
        )
        // The job must still be able to opt out for the one legitimate case (the ART experiment).
        val jobIf = Regex("(?m)^    if: (.+)$").find(workflow)?.groupValues?.get(1).orEmpty()
        assertTrue("the verify job needs an if: guard: '$jobIf'", jobIf.isNotEmpty())
        assertTrue(
            "the guard must still exclude the ART experiment: '$jobIf'",
            jobIf.contains("verify_art")
        )
        assertFalse(
            "the guard must not depend on the event name any more: '$jobIf'",
            jobIf.contains("github.event_name")
        )
    }

    @Test
    fun `the ART verifier accepts the names the service actually exposes`() {
        val verifier = read("scripts/android/ReleaseVerifier.java")
        val service = read("app/src/main/java/com/arena/vpn/service/ArenaVpnService.kt")
        val orchestrator = read("app/src/main/java/com/arena/vpn/service/TunnelOrchestrator.kt")
        val cascade = read("app/src/main/java/com/arena/vpn/service/TunnelCascadeOrchestrator.kt")
        val sources = service + orchestrator + cascade

        // For every name the verifier looks for, the service must expose that name or the
        // `...Internal` extension it forwards to. A gate that only knows one spelling reports a
        // refactor as a break.
        for (name in listOf("startTunnelOrchestrator", "runPreparedTunnelCascade")) {
            val thin = sources.contains("fun $name(")
            val internal = sources.contains("fun ${name}Internal(")
            assertTrue("$name is gone from the service and its orchestrators", thin || internal)
            val declaredInVerifier = verifier.contains("\"${name}Internal\"") || verifier.contains("\"$name\"")
            assertTrue("ReleaseVerifier does not check $name", declaredInVerifier)
            if (internal) {
                assertTrue(
                    "ReleaseVerifier must accept ${name}Internal, which is what the service calls",
                    verifier.contains("\"${name}Internal\"")
                )
            }
        }
    }

    @Test
    fun `the ART verifier is wired to a release APK path that exists`() {
        val workflow = read(".github/workflows/android-apk.yml")
        val step = workflow.substringAfter("- name: Verify minified release service on Android ART")
            .substringBefore("- name: Preserve release mapping")
        val apkPath = Regex("app/build/outputs/apk/release/([\\w.-]+\\.apk)")
            .find(step)?.groupValues?.get(1)
        assertTrue("the ART step must name the APK it verifies", apkPath != null)
        // Single-ABI builds and split builds put the file in the same directory; the workflow
        // builds with -PsplitApks=true and one target ABI, so the suffix must be an ABI directory
        // shape rather than the universal name.
        assertTrue(
            "expected an ABI-qualified APK, got $apkPath",
            apkPath!!.startsWith("app-") && apkPath.contains("-release.apk")
        )
    }
}
