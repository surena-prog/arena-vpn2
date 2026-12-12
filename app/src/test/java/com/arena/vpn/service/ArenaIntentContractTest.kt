package com.arena.vpn.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Contract between AndroidManifest.xml intent actions and the Kotlin action
 * constants — the exact class of drift that produces UI↔backend
 * inconsistencies (a surface sends an action nobody handles, or the manifest
 * advertises a receiver action no code references).
 *
 * Runs as a plain JVM test: it reads the two source files directly, so no
 * Android framework is required.
 */
class ArenaIntentContractTest {

    private fun manifestFile(): File =
        sequenceOf(
            File("src/main/AndroidManifest.xml"),
            File("app/src/main/AndroidManifest.xml"),
        ).firstOrNull { it.exists() }
            ?: error("AndroidManifest.xml not found from ${File(".").absolutePath}")

    private fun sourceFile(relative: String): File =
        sequenceOf(
            File("src/main/java/$relative"),
            File("app/src/main/java/$relative"),
        ).firstOrNull { it.exists() }
            ?: error("$relative not found from ${File(".").absolutePath}")

    private fun manifestAppActions(): List<String> =
        manifestFile().readText()
            .split("android:name=\"")
            .drop(1)
            .map { it.substringBefore('"') }
            .filter { it.startsWith("com.arena.vpn.") }

    @Test
    fun everyManifestAppActionIsHandledInCode() {
        val handled = setOf(
            sourceFile("com/arena/vpn/service/ArenaIpc.kt").readText(),
            sourceFile("com/arena/vpn/service/ArenaAutomationReceiver.kt").readText(),
            sourceFile("com/arena/vpn/ui/VpnPermissionLaunchActivity.kt").readText(),
            sourceFile("com/arena/vpn/widget/ArenaControlWidgetProvider.kt").readText(),
            sourceFile("com/arena/vpn/service/ArenaTileService.kt").readText(),
            sourceFile("com/arena/vpn/service/ArenaBootReceiver.kt").readText(),
        ).joinToString("\n")

        val actions = manifestAppActions()
        assertTrue("manifest declares no app actions", actions.isNotEmpty())
        val dead = actions.filter { !handled.contains("\"$it\"") }
        assertEquals("manifest actions with no code reference: $dead", emptyList<String>(), dead)
    }

    @Test
    fun arenaIpcActionConstantsAreUniqueAndNamespaced() {
        val source = sourceFile("com/arena/vpn/service/ArenaIpc.kt").readText()
        val values = Regex("""const val ACTION_[A-Z_]+ = "([^"]+)"""")
            .findAll(source)
            .map { it.groupValues[1] }
            .toList()
        assertTrue("ArenaIpc declares no ACTION_ constants", values.isNotEmpty())
        assertEquals("duplicate action values: ${values.groupingBy { it }.eachCount().filter { it.value > 1 }}",
            values.size, values.toSet().size)
        val bad = values.filter { !it.startsWith("com.arena.vpn.action.") }
        assertEquals("actions outside the com.arena.vpn.action namespace: $bad",
            emptyList<String>(), bad)
    }
}
