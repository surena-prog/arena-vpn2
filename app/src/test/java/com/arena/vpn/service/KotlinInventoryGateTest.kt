package com.arena.vpn.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The canonical Kotlin inventory gate, as it exists in `app/build.gradle.kts`.
 *
 * ## Why a test reads a build script
 *
 * The gate is a `fun` that runs at configuration time, so it has no compiled form a JVM test could
 * call. What it *does* have is a clear contract, and that contract was violated in CI in a way no
 * local run could see: a checkout carrying two Kotlin files of its own (`EmbeddedDesync.kt`,
 * `LocalSniForwarder.kt`) failed the build with a message that named no remedy, and the only
 * reaction available to a reader was to guess. It failed three times in a row for that reason.
 *
 * So these tests pin the two things that make the failure recoverable rather than mysterious:
 *
 *  - the message must carry the exact command that fixes it;
 *  - the bypass must be opt-in, must name every path it ignores, and must not be on by default.
 *
 * They also pin the invariant the gate exists for, by re-deriving it from the tree: every `.kt`
 * file under `src/main/java` and `src/test/java` has to be registered, and every registration has
 * to have a file. That is the same check `scripts/sync-kotlin-inventory.py --check` performs.
 */
class KotlinInventoryGateTest {

    private val repoRoot: File = generateSequence(File(System.getProperty("user.dir")!!)) { it.parentFile }
        .first { File(it, "app/build.gradle.kts").isFile }

    private fun buildScript(): String = File(repoRoot, "app/build.gradle.kts").readText()

    private fun registered(setName: String): Set<String> {
        val body = Regex("$setName = setOf\\((.*?)\\n\\)", RegexOption.DOT_MATCHES_ALL)
            .find(buildScript())?.groupValues?.get(1)
            ?: error("$setName set not found in app/build.gradle.kts")
        return Regex("\"([^\"]+)\"").findAll(body).map { it.groupValues[1] }.toSet()
    }

    private fun onDisk(relativeRoot: String): Set<String> {
        val root = File(repoRoot, relativeRoot)
        return root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .map { it.relativeTo(root).invariantSeparatorsPath }
            .toSet()
    }

    // ── the contract the gate enforces, re-derived ──────────────────────────

    @Test
    fun `every Kotlin source on disk is registered, and every registration has a file`() {
        for ((setName, root) in listOf(
            "canonicalMainKt" to "app/src/main/java",
            "canonicalTestKt" to "app/src/test/java"
        )) {
            val disk = onDisk(root)
            val reg = registered(setName)
            assertEquals("$setName has unreviewed files on disk: ${disk - reg}", emptySet<String>(), disk - reg)
            assertEquals("$setName names files that do not exist: ${reg - disk}", emptySet<String>(), reg - disk)
            assertTrue("$setName should not be empty", reg.isNotEmpty())
        }
    }

    @Test
    fun `this file is itself registered`() {
        // A gate that verifies the inventory but skips its own test file would be the exact
        // shape of failure it exists to catch.
        assertTrue(
            "KotlinInventoryGateTest.kt must be in canonicalTestKt",
            "com/arena/vpn/service/KotlinInventoryGateTest.kt" in registered("canonicalTestKt")
        )
    }

    // ── the failure has to be actionable ────────────────────────────────────

    @Test
    fun `the failure message carries the command that repairs it`() {
        val script = buildScript()
        // The remedy, by name. A message that only says "add each path, or delete the file" asks
        // the reader to hand-edit a 90-entry set; three CI runs were spent discovering that.
        assertTrue(
            "the gate must name scripts/sync-kotlin-inventory.py --write",
            script.contains("scripts/sync-kotlin-inventory.py --write")
        )
        assertTrue(
            "the repair script must actually exist",
            File(repoRoot, "scripts/sync-kotlin-inventory.py").isFile
        )
    }

    @Test
    fun `the bypass is opt-in, loud, and off by default`() {
        val script = buildScript()
        // Off by default: the flag is read from a Gradle property or an env var, never hard-coded
        // to true. If someone inverted this the gate would stop existing.
        assertTrue(
            "bypass must read the Gradle property",
            script.contains("findProperty(\"inventory.allowUnregistered\")")
        )
        assertTrue(
            "bypass must read the env var",
            script.contains("ARENA_INVENTORY_ALLOW_UNREGISTERED")
        )
        assertFalse(
            "the bypass must never be defaulted on",
            script.contains("val allowUnregistered = true") || script.contains("val allowUnregistered: Boolean = true")
        )
        // Loud: it must print what it ignored, not just return.
        val bypassBlock = script.substringAfter("if (allowUnregistered) {").substringBefore("val message")
        assertTrue("bypass must print a WARNING", bypassBlock.contains("WARNING"))
        assertTrue("bypass must name the ignored paths", bypassBlock.contains("unexpected"))
    }

    @Test
    fun `the workflows never set the bypass`() {
        // AGENTS.md says this repository does not use the escape hatch: here the inventory is part
        // of the review. If a workflow ever sets it, the gate is gone in CI and this test is the
        // one that should have said so.
        val workflows = File(repoRoot, ".github/workflows").listFiles().orEmpty()
        assertTrue("expected workflow files", workflows.isNotEmpty())
        for (wf in workflows) {
            val text = wf.readText()
            assertFalse(
                "${wf.name} sets the inventory bypass",
                text.contains("ALLOW_UNREGISTERED") || text.contains("allowUnregistered")
            )
        }
    }
}
