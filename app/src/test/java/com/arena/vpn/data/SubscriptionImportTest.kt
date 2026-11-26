package com.arena.vpn.data

import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.PersistedStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `BUG-2026-247`: a verified subscription body never produced a profile.
 *
 * The refresh button fetched the body, verified the Ed25519 signature, parsed the URIs and then
 * counted them — `SubscriptionUpdater.mergeIntoStore` had no caller anywhere in `app/src/main`.
 * The user could add a subscription, watch it report "✓ 12 profiles", and still have nothing to
 * connect to.
 *
 * These tests pin the merge that now runs, because the failure mode is silent: a merge that
 * duplicates on every sync or deletes a personal profile looks exactly like a working one until
 * the user notices their own server is gone.
 */
class SubscriptionImportTest {

    private fun profile(name: String, id: String = java.util.UUID.randomUUID().toString()) =
        ArenaProfile(id = id, name = name, protocol = AetherProtocol.MASQUE_H3)

    private fun store(profiles: List<ArenaProfile>, activeId: String = profiles.first().id) =
        PersistedStore(profiles = profiles, activeProfileId = activeId)

    private fun subscription() = ProfileSubscription(
        id = "sub-1",
        name = "team",
        url = "https://example.invalid/list.txt"
    )

    private fun uriFor(profile: ArenaProfile): String = AetherCommandBuilder.exportProfileUri(profile)

    @Test
    fun `a first sync adds the subscription's profiles and reports their ids`() {
        val mine = profile("my own server", id = "personal-1")
        val theirs = profile("team server", id = "sub-profile-1")

        val (next, imported) = SubscriptionUpdater.mergeIntoStore(
            store = store(listOf(mine)),
            subscription = subscription(),
            profileUris = listOf(uriFor(theirs))
        )

        assertEquals(1, imported.size)
        assertEquals(imported.toSet(), next.profiles.map { it.id }.filter { it != "personal-1" }.toSet())
        // Import generates a local id; the active personal profile must not be stolen.
        assertEquals("personal-1", next.activeProfileId)
    }

    @Test
    fun `a refresh replaces its own profiles instead of appending duplicates`() {
        val theirs = profile("team server", id = "sub-profile-1")
        val mine = profile("my own server", id = "personal-1")
        val afterFirst = store(listOf(mine, theirs), activeId = "sub-profile-1")

        val (next, imported) = SubscriptionUpdater.mergeIntoStore(
            store = afterFirst,
            subscription = subscription(),
            profileUris = listOf(uriFor(theirs)),
            replaceExisting = listOf("sub-profile-1")
        )

        assertEquals(1, imported.size)
        assertEquals(2, next.profiles.size)
        assertTrue("the old subscription-owned id is replaced", next.profiles.none { it.id == "sub-profile-1" })
        assertEquals(1, next.profiles.count { it.name == "team server" })
        assertTrue("personal profile survives a refresh", next.profiles.any { it.id == "personal-1" })
        assertEquals("a removed active id moves to its newly imported replacement", imported.single(), next.activeProfileId)
    }

    @Test
    fun `a profile the user added by hand between syncs is not deleted`() {
        val subscriptionOwned = profile("old team server", id = "sub-profile-1")
        val handMade = profile("added after the last sync", id = "hand-1")

        val (next, _) = SubscriptionUpdater.mergeIntoStore(
            store = store(listOf(subscriptionOwned, handMade), activeId = "hand-1"),
            subscription = subscription(),
            // The new body no longer carries the subscription's previous profile.
            profileUris = emptyList(),
            replaceExisting = listOf("sub-profile-1")
        )

        // Nothing to import -> nothing may be dropped either; a sync that removes a server is not
        // a sync. (`removeImportedProfiles` is the only path that deletes, and only on unsubscribe.)
        assertEquals(setOf("sub-profile-1", "hand-1"), next.profiles.map { it.id }.toSet())
        assertTrue("the active personal profile stays active", next.activeProfileId == "hand-1")
    }

    @Test
    fun `unsubscribing removes what the subscription imported and nothing else`() {
        val mine = profile("mine", id = "personal-1")
        val theirsA = profile("a", id = "sub-a")
        val theirsB = profile("b", id = "sub-b")

        val next = SubscriptionUpdater.removeImportedProfiles(
            store(listOf(mine, theirsA, theirsB), activeId = "personal-1"),
            listOf("sub-a", "sub-b")
        )

        assertEquals(listOf("personal-1"), next.profiles.map { it.id })
        assertEquals("personal-1", next.activeProfileId)
    }

    @Test
    fun `unsubscribing moves the active profile off an id that disappears`() {
        val theirs = profile("team", id = "sub-a")
        val mine = profile("mine", id = "personal-1")

        val next = SubscriptionUpdater.removeImportedProfiles(
            store(listOf(theirs, mine), activeId = "sub-a"),
            listOf("sub-a")
        )

        assertNotEquals("sub-a", next.activeProfileId)
        assertEquals("personal-1", next.activeProfileId)
    }

    @Test
    fun `an unknown id list is a no-op`() {
        val current = store(listOf(profile("mine", id = "personal-1")))
        val next = SubscriptionUpdater.removeImportedProfiles(current, listOf("does-not-exist"))
        assertEquals(current, next)
    }

    @Test
    fun `an unparseable URI is skipped, not turned into a placeholder profile`() {
        val theirs = profile("team", id = "sub-1")
        val (next, imported) = SubscriptionUpdater.mergeIntoStore(
            store = store(listOf(profile("mine", id = "personal-1"))),
            subscription = subscription(),
            profileUris = listOf("arena://not-a-profile", uriFor(theirs), uriFor(theirs))
        )
        assertEquals(1, imported.size)
        assertEquals(imported.single(), next.profiles.single { it.name == "team" }.id)
        assertEquals(2, next.profiles.size)
    }
}
