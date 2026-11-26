package com.arena.vpn.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class InstalledAppsPolicyTest {

    private fun app(pkg: String, label: String, system: Boolean = false) =
        InstalledAppItem(packageName = pkg, label = label, isSystemApp = system)

    @Test
    fun `without the permission only the launchable apps are listed`() {
        // What getInstalledApplications returns in a build without QUERY_ALL_PACKAGES: the platform
        // has filtered everything else out, so an empty-ish installed list is the normal case.
        val installed = listOf(app("com.arena.vpn", "Arena"))
        val launchable = listOf(
            app("com.android.chrome", "Chrome"),
            app("org.telegram.messenger", "Telegram")
        )
        val merged = InstalledAppsPolicy.merge(installed, launchable, "com.arena.vpn")
        assertEquals(
            listOf("com.android.chrome", "org.telegram.messenger"),
            merged.map { it.packageName }
        )
    }

    @Test
    fun `the permission path is unchanged - every installed package is kept`() {
        val installed = listOf(
            app("com.android.chrome", "Chrome"),
            app("com.android.settings", "Settings", system = true),
            app("com.arena.vpn", "Arena")
        )
        val launchable = listOf(app("com.android.chrome", "Chrome"))
        val merged = InstalledAppsPolicy.merge(installed, launchable, "com.arena.vpn")
        assertEquals(listOf("com.android.chrome", "com.android.settings"), merged.map { it.packageName })
        assertEquals(2, merged.size)
        // The platform's own system-app verdict survives the union.
        assertTrue(merged.first { it.packageName == "com.android.settings" }.isSystemApp)
    }

    @Test
    fun `a package in both lists never appears twice and the installed record wins`() {
        val installed = listOf(app("com.foo", "Foo", system = true))
        val launchable = listOf(app("com.foo", "Foo launcher", system = false))
        val merged = InstalledAppsPolicy.merge(installed, launchable, "com.arena.vpn")
        assertEquals(1, merged.size)
        assertEquals("Foo", merged.single().label)
        assertTrue(merged.single().isSystemApp)
    }

    @Test
    fun `our own package and blank names are never listed`() {
        val merged = InstalledAppsPolicy.merge(
            installed = listOf(app("com.arena.vpn", "Arena"), app("", "blank")),
            launchable = listOf(app("com.arena.vpn", "Arena"), app(" ", "space")),
            excludePackage = "com.arena.vpn"
        )
        assertTrue(merged.isEmpty())
    }

    @Test
    fun `ordering is deterministic by label then package`() {
        val first = InstalledAppsPolicy.merge(
            installed = listOf(app("com.b", "Same"), app("com.c", "Alpha"), app("com.a", "Same")),
            launchable = emptyList(),
            excludePackage = "com.arena.vpn"
        )
        val second = InstalledAppsPolicy.merge(
            installed = listOf(app("com.a", "Same"), app("com.c", "Alpha"), app("com.b", "Same")),
            launchable = emptyList(),
            excludePackage = "com.arena.vpn"
        )
        assertEquals(second, first)
        assertEquals(listOf("com.c", "com.a", "com.b"), first.map { it.packageName })
    }

    @Test
    fun `an invisible system package still appears when it has a launcher entry`() {
        val merged = InstalledAppsPolicy.merge(
            installed = emptyList(),
            launchable = listOf(app("com.oem.browser", "Browser", system = true)),
            excludePackage = "com.arena.vpn"
        )
        assertEquals("com.oem.browser", merged.single().packageName)
    }
}
