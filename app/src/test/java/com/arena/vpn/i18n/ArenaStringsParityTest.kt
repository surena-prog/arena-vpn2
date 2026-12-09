package com.arena.vpn.i18n

import com.arena.vpn.model.AppLanguage
import kotlin.reflect.full.memberProperties
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Guards the FA/EN parity of [ArenaStrings]: every surface (dashboard,
 * control widget, compact widget badge, notifications, tile) resolves
 * copy through [stringsFor], so a blank or accidentally-identical
 * translation silently ships wrong UI text.
 */
class ArenaStringsParityTest {

    private val allLanguages = AppLanguage.entries

    /** Reflection over every `val ...: String` property of the data class. */
    private fun stringFields(instance: ArenaStrings): Map<String, String> =
        ArenaStrings::class.memberProperties
            .filter { it.returnType.classifier == String::class }
            .associate { it.name to it.get(instance) as String }

    @Test
    fun `every language provides non-blank copy for every field`() {
        val reference = stringFields(stringsFor(AppLanguage.ENGLISH))
        assertTrue(reference.isNotEmpty())
        for (language in allLanguages) {
            val localized = stringFields(stringsFor(language))
            for ((key, value) in reference) {
                assertTrue(
                    "$language.$key is blank",
                    localized.getValue(key).isNotBlank(),
                )
            }
        }
    }

    @Test
    fun `fa and en badge states are distinct`() {
        val fa = stringsFor(AppLanguage.PERSIAN)
        val en = stringsFor(AppLanguage.ENGLISH)
        assertNotEquals("badgeOff must differ across languages", fa.badgeOff, en.badgeOff)
        assertNotEquals("badgeOn must differ across languages", fa.badgeOn, en.badgeOn)
        assertNotEquals("badgeOn and badgeOff must differ within a language", en.badgeOn, en.badgeOff)
        assertNotEquals("badgeOn and badgeOff must differ within a language", fa.badgeOn, fa.badgeOff)
    }
}
