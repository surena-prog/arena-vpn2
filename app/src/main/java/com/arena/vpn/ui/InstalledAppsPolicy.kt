package com.arena.vpn.ui

/**
 * Builds the Split-Tunneling app list from whatever package visibility the build actually has.
 *
 * `ADR-04` in `docs/41` left one question open: keep `QUERY_ALL_PACKAGES`, or move to a `<queries>`
 * element and lose every package that has no launcher entry. Whichever manifest is compiled, the
 * platform behaves in one of two ways:
 *
 *  - with the permission, `getInstalledApplications` returns every package on the device;
 *  - without it, the same call silently returns only the packages this app is allowed to see, and
 *    `queryIntentActivities(MAIN / LAUNCHER)` is the only reliable way to still offer a usable list.
 *
 * This function is a plain union keyed by package name, so the loader does not need to know which
 * manifest it was built into, an app that has a launcher entry but was invisible to
 * `getInstalledApplications` still shows up, and the ordering / filtering rules can be tested on the
 * JVM instead of on a device.
 */
object InstalledAppsPolicy {

    /**
     * Union of [installed] and [launchable], one row per package, sorted by lowercase label.
     *
     * [installed] wins when a package appears in both: it is the record that carries the platform's
     * own `FLAG_SYSTEM` / `FLAG_UPDATED_SYSTEM_APP` verdict, and this function must not overwrite a
     * fact with a guess. Ordering is `label.lowercase()` then `packageName`, so two apps with the
     * same label do not swap places between two loads.
     */
    fun merge(
        installed: List<InstalledAppItem>,
        launchable: List<InstalledAppItem>,
        excludePackage: String
    ): List<InstalledAppItem> {
        val byPackage = LinkedHashMap<String, InstalledAppItem>()
        for (item in installed) {
            if (!isListable(item, excludePackage)) continue
            byPackage[item.packageName] = item
        }
        for (item in launchable) {
            if (!isListable(item, excludePackage)) continue
            if (!byPackage.containsKey(item.packageName)) byPackage[item.packageName] = item
        }
        return byPackage.values.sortedWith(
            compareBy({ it.label.lowercase() }, { it.packageName })
        )
    }

    /** Our own package is never a Split-Tunneling target, and a blank name is not a package. */
    private fun isListable(item: InstalledAppItem, excludePackage: String): Boolean =
        item.packageName.isNotBlank() && item.packageName != excludePackage
}
