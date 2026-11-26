package com.arena.vpn.data

import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.CachedEndpointEntry
import com.arena.vpn.model.CachedNetworkSlot
import com.arena.vpn.model.CachedVlessEndpointEntry
import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.model.NetworkCacheDatabase
import com.arena.vpn.service.AutoPilotSupervisor
import com.arena.vpn.vless.VlessCleanEndpointMemory
import com.arena.vpn.vless.VlessWsConfig
import java.net.InetAddress
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkCacheScopedEndpointTest {

    @Test
    fun `unknown capability snapshot preserves observed IPv6 route without becoming cacheable`() {
        val unknown = NetworkCacheStore.unknownNetworkIdentity(
            networkHandle = 123L,
            hasIpv6Route = true
        )

        assertEquals(NetworkCacheStore.UNKNOWN_NETWORK_HASH, unknown.networkHash)
        assertEquals(123L, unknown.physicalNetworkHandle)
        assertTrue("route evidence must survive a transient capability gap", unknown.hasIpv6Route)
        assertFalse(NetworkCacheStore.isKnownNetworkHash(unknown.networkHash))
    }

    @Test
    fun `unvalidated active network cannot bypass validated physical candidates`() {
        assertFalse(
            NetworkCacheStore.canUseActivePhysicalNetworkImmediately(
                isVpn = false,
                hasInternet = true,
                isValidated = false
            )
        )
        assertFalse(
            NetworkCacheStore.canUseActivePhysicalNetworkImmediately(
                isVpn = true,
                hasInternet = true,
                isValidated = true
            )
        )
        assertTrue(
            NetworkCacheStore.canUseActivePhysicalNetworkImmediately(
                isVpn = false,
                hasInternet = true,
                isValidated = true
            )
        )
    }

    @Test
    fun `IPv6 route hint recognizes global addresses and default gateways independently`() {
        val globalV6 = InetAddress.getByName("2001:db8::1")
        val linkLocalV6 = InetAddress.getByName("fe80::1")
        val ipv4 = InetAddress.getByName("192.0.2.1")

        assertTrue(NetworkCacheStore.ipv6RoutePresent(listOf(globalV6), hasDefaultV6Gateway = false))
        assertTrue(NetworkCacheStore.ipv6RoutePresent(emptyList(), hasDefaultV6Gateway = true))
        assertFalse(NetworkCacheStore.ipv6RoutePresent(listOf(linkLocalV6, ipv4), hasDefaultV6Gateway = false))
    }

    @Test
    fun `physical network fingerprint is stable and distinguishes network identities`() {
        val wifi = NetworkFingerprintInput(
            transport = "Wi-Fi",
            stableNetworkId = "ssid=HomeNet|config=4",
            interfaceName = "wlan0",
            defaultGateways = listOf("192.168.1.1", "fe80::1"),
            dnsServers = listOf("192.168.1.1", "1.1.1.1"),
            linkMtu = 1500
        )
        val sameWifiWithDifferentListOrder = wifi.copy(
            transport = "wifi",
            defaultGateways = listOf("FE80::1", "192.168.1.1"),
            dnsServers = wifi.dnsServers.reversed()
        )
        val otherWifi = wifi.copy(stableNetworkId = "ssid=CoffeeShop|config=9")
        val cellular = wifi.copy(transport = "cellular", stableNetworkId = "mccmnc=43211|sub=1")
        val delimiterBoundaryA = wifi.copy(stableNetworkId = "ssid=HomeNet|wlan0", interfaceName = "wlan0")
        val delimiterBoundaryB = wifi.copy(stableNetworkId = "ssid=HomeNet", interfaceName = "wlan0|wlan0")
        val listBoundaryA = wifi.copy(defaultGateways = listOf("192.0.2.1,192.0.2.2"))
        val listBoundaryB = wifi.copy(defaultGateways = listOf("192.0.2.1", "192.0.2.2"))

        val homeHash = NetworkCacheStore.fingerprintNetwork(wifi)
        assertEquals(homeHash, NetworkCacheStore.fingerprintNetwork(sameWifiWithDifferentListOrder))
        assertNotEquals(homeHash, NetworkCacheStore.fingerprintNetwork(otherWifi))
        assertNotEquals(homeHash, NetworkCacheStore.fingerprintNetwork(cellular))
        assertNotEquals(
            "unescaped field delimiters must not alias separate network identities",
            NetworkCacheStore.fingerprintNetwork(delimiterBoundaryA),
            NetworkCacheStore.fingerprintNetwork(delimiterBoundaryB)
        )
        assertNotEquals(
            "address-list element boundaries must be unambiguous too",
            NetworkCacheStore.fingerprintNetwork(listBoundaryA),
            NetworkCacheStore.fingerprintNetwork(listBoundaryB)
        )
        assertTrue(homeHash.matches(Regex("[0-9a-f]{16}")))
        assertFalse(NetworkCacheStore.isKnownNetworkHash(NetworkCacheStore.UNKNOWN_NETWORK_HASH))
        assertFalse(NetworkCacheStore.isKnownNetworkHash("  ${NetworkCacheStore.UNKNOWN_NETWORK_HASH.uppercase()} "))
    }

    @Test
    fun `VLESS persisted hits isolate network target and route and expire after the lease`() {
        val now = 2_000_000L
        val firstTarget = "hashed-target:direct"
        val tunnelTarget = "hashed-target:tunnel"
        val wifiHash = "1111222233334444"
        val mobileHash = "aaaabbbbccccdddd"

        var db = NetworkCacheStore.upsertVlessSuccessesPure(
            db = NetworkCacheDatabase(),
            networkHash = wifiHash,
            networkLabel = "Wi-Fi • #1111",
            targetScopeKey = firstTarget,
            endpoints = listOf("162.159.192.10:443" to 80L, "[2606:4700::1]:443" to 95L),
            nowMs = now
        )
        db = NetworkCacheStore.upsertVlessSuccessesPure(
            db = db,
            networkHash = wifiHash,
            networkLabel = "",
            targetScopeKey = tunnelTarget,
            endpoints = listOf("162.159.192.11:443" to 110L),
            nowMs = now + 1L
        )
        db = NetworkCacheStore.upsertVlessSuccessesPure(
            db = db,
            networkHash = mobileHash,
            networkLabel = "Mobile • #aaaa",
            targetScopeKey = firstTarget,
            endpoints = listOf("162.159.192.99:443" to 33L),
            nowMs = now + 2L
        )

        val wifiSlot = db.slots.getValue(wifiHash)
        val mobileSlot = db.slots.getValue(mobileHash)
        assertEquals(
            "162.159.192.99:443",
            NetworkCacheStore.freshVlessEndpoints(mobileSlot.vlessEndpointSets.getValue(firstTarget), now + 3L).single().endpoint
        )
        assertEquals(2, NetworkCacheStore.freshVlessEndpoints(wifiSlot.vlessEndpointSets.getValue(firstTarget), now + 3L).size)
        assertEquals("162.159.192.10:443", NetworkCacheStore.freshVlessEndpoints(wifiSlot.vlessEndpointSets.getValue(firstTarget), now + 2L).first().endpoint)
        assertEquals(1, NetworkCacheStore.freshVlessEndpoints(wifiSlot.vlessEndpointSets.getValue(tunnelTarget), now + 2L).size)
        assertTrue(db.slots.containsKey(mobileHash))
        assertFalse(
            NetworkCacheStore.freshVlessEndpoints(wifiSlot.vlessEndpointSets.getValue(firstTarget), now + 3L)
                .any { it.endpoint == "162.159.192.99:443" }
        )
        assertTrue(
            NetworkCacheStore.freshVlessEndpoints(
                wifiSlot.vlessEndpointSets.getValue(firstTarget),
                now + NetworkCacheStore.VLESS_ENDPOINT_TTL_MS + 1L
            ).isEmpty()
        )
        assertTrue(
            "missing and future timestamps cannot grant a VLESS endpoint a lease",
            NetworkCacheStore.freshVlessEndpoints(
                listOf(
                    CachedVlessEndpointEntry("162.159.192.13:443", lastSuccessEpochMs = 0L),
                    CachedVlessEndpointEntry("162.159.192.14:443", lastSuccessEpochMs = now + 1L)
                ),
                now
            ).isEmpty()
        )

        assertEquals(
            "an invalid clock must not expire every target while forgetting one endpoint",
            db,
            NetworkCacheStore.forgetVlessEndpointPure(
                db = db,
                networkHash = wifiHash,
                targetScopeKey = firstTarget,
                endpoint = "162.159.192.10:443",
                nowMs = 0L
            )
        )
        val forgotten = NetworkCacheStore.forgetVlessEndpointPure(
            db = db,
            networkHash = wifiHash,
            targetScopeKey = firstTarget,
            endpoint = "162.159.192.10:443",
            nowMs = now + 3L
        )
        assertEquals(
            listOf("[2606:4700::1]:443"),
            forgotten.slots.getValue(wifiHash).vlessEndpointSets.getValue(firstTarget).map { it.endpoint }
        )
        assertEquals(
            "the direct-route failure must not remove its tunneled sibling",
            "162.159.192.11:443",
            forgotten.slots.getValue(wifiHash).vlessEndpointSets.getValue(tunnelTarget).single().endpoint
        )
    }

    @Test
    fun `VLESS persisted endpoint sets survive cache file roundtrip and reject unknown networks`() {
        val directory = Files.createTempDirectory("vless-network-cache").toFile()
        try {
            NetworkCacheStore.recordVlessSuccesses(
                filesDir = directory,
                networkHash = "1122334455667788",
                targetScopeKey = "target-hash:direct",
                endpoints = listOf("162.159.192.12:443" to 66L),
                nowMs = 3_000_000L
            )
            assertEquals(
                listOf("162.159.192.12:443"),
                NetworkCacheStore.cachedVlessEndpoints(
                    filesDir = directory,
                    networkHash = "1122334455667788",
                    targetScopeKey = "target-hash:direct",
                    nowMs = 3_000_001L
                ).map { it.endpoint }
            )
            assertTrue(
                NetworkCacheStore.cachedVlessEndpoints(
                    filesDir = directory,
                    networkHash = NetworkCacheStore.UNKNOWN_NETWORK_HASH,
                    targetScopeKey = "target-hash:direct",
                    nowMs = 3_000_001L
                ).isEmpty()
            )
            NetworkCacheStore.recordVlessSuccesses(
                filesDir = directory,
                networkHash = NetworkCacheStore.UNKNOWN_NETWORK_HASH,
                targetScopeKey = "target-hash:direct",
                endpoints = listOf("162.159.192.13:443" to 70L),
                nowMs = 3_000_002L
            )
            assertFalse(NetworkCacheStore.load(directory).slots.containsKey(NetworkCacheStore.UNKNOWN_NETWORK_HASH))
            assertEquals(2, NetworkCacheStore.load(directory).schemaVersion)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun `VLESS keys hash logical target and keep direct and tunneled routes distinct`() {
        val first = VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:443" +
                "?type=ws&security=tls&sni=front.example.com&host=front.example.com&path=%2Fws"
        ).getOrThrow()
        val sameTargetDifferentCredential = VlessWsConfig.parse(
            "vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@edge.example.com:443" +
                "?type=ws&security=tls&sni=front.example.com&host=front.example.com&path=%2Fws"
        ).getOrThrow()
        val otherTarget = VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:443" +
                "?type=ws&security=tls&sni=front.example.com&host=front.example.com&path=%2Fother"
        ).getOrThrow()
        val delimiterTargetA = first.copy(sni = "front.example.com|alt", wsHost = "host.example.com")
        val delimiterTargetB = first.copy(sni = "front.example.com", wsHost = "alt|host.example.com")

        val direct = VlessCleanEndpointMemory.keyFor("1122334455667788", first, viaPreTunnel = false)
        val sameTarget = VlessCleanEndpointMemory.keyFor(
            "1122334455667788", sameTargetDifferentCredential, viaPreTunnel = false
        )
        val tunneled = VlessCleanEndpointMemory.keyFor("1122334455667788", first, viaPreTunnel = true)
        val differentTarget = VlessCleanEndpointMemory.keyFor("1122334455667788", otherTarget, viaPreTunnel = false)

        assertEquals(direct.targetScope, sameTarget.targetScope)
        assertEquals(direct.targetScope, tunneled.targetScope)
        assertNotEquals(direct.persistentTargetScopeKey, tunneled.persistentTargetScopeKey)
        assertNotEquals(direct.targetScope, differentTarget.targetScope)
        assertNotEquals(
            "field delimiters inside URI components must not alias distinct logical targets",
            VlessCleanEndpointMemory.keyFor("1122334455667788", delimiterTargetA, false).targetScope,
            VlessCleanEndpointMemory.keyFor("1122334455667788", delimiterTargetB, false).targetScope
        )
        assertFalse(direct.persistentTargetScopeKey.contains("edge.example"))
    }

    @Test
    fun `Aether cache selection rejects stale endpoints and failures stay protocol-specific`() {
        val now = 9_000_000L
        val networkHash = "feedfacecafebeef"
        var db = NetworkCacheStore.upsertSuccessPure(
            NetworkCacheDatabase(), networkHash, "Wi-Fi", "162.159.192.20:443",
            AetherProtocol.MASQUE_H3, 110L, now
        )
        db = NetworkCacheStore.upsertSuccessPure(
            db, networkHash, "Wi-Fi", "162.159.192.20:443",
            AetherProtocol.MASQUE_H2, 140L, now
        )
        db = db.copy(slots = db.slots + (networkHash to db.slots.getValue(networkHash).copy(
            bestEndpoints = db.slots.getValue(networkHash).bestEndpoints + CachedEndpointEntry(
                endpoint = "162.159.192.21:443",
                protocol = AetherProtocol.MASQUE_H2,
                rttMs = 50L,
                lastSuccessEpochMs = now - NetworkCacheStore.AETHER_ENDPOINT_TTL_MS - 1L
            )
        )))

        val slot = db.slots.getValue(networkHash)
        assertEquals(
            listOf("162.159.192.20:443"),
            NetworkCacheStore.usableCachedEndpoints(slot, udpAllowed = true, nowMs = now).map { it.endpoint }.distinct()
        )
        assertTrue(
            NetworkCacheStore.usableCachedEndpoints(
                slot.copy(bestEndpoints = listOf(CachedEndpointEntry("edge.example:443", AetherProtocol.MASQUE_H2))),
                udpAllowed = true,
                nowMs = now
            ).isEmpty()
        )

        assertEquals(
            "an invalid injected clock must not erase or rewrite otherwise fresh winners",
            db,
            NetworkCacheStore.upsertSuccessPure(
                db, networkHash, "Wi-Fi", "162.159.192.22:443", AetherProtocol.MASQUE_H2, 90L, nowMs = 0L
            )
        )
        assertEquals(
            db,
            NetworkCacheStore.markFailurePure(
                db, networkHash, "162.159.192.20:443", nowMs = 0L, protocol = AetherProtocol.MASQUE_H3
            )
        )

        val afterUdpFailure = NetworkCacheStore.markFailurePure(
            db, networkHash, "162.159.192.20:443", now + 1L, AetherProtocol.MASQUE_H3
        )
        val entries = afterUdpFailure.slots.getValue(networkHash).bestEndpoints
        assertEquals(1, entries.first { it.protocol == AetherProtocol.MASQUE_H3 }.failCount)
        assertEquals(0, entries.first { it.protocol == AetherProtocol.MASQUE_H2 }.failCount)
        assertFalse(entries.any { it.endpoint == "162.159.192.21:443" })
    }

    @Test
    fun `default Aether selection applies the real wall-clock TTL and refuses missing timestamps`() {
        val now = System.currentTimeMillis()
        val slot = CachedNetworkSlot(
            networkHash = "1122aabb3344ccdd",
            networkLabel = "Wi-Fi",
            bestEndpoints = listOf(
                CachedEndpointEntry(
                    endpoint = "162.159.192.40:443",
                    protocol = AetherProtocol.MASQUE_H2,
                    rttMs = 60L,
                    lastSuccessEpochMs = now - NetworkCacheStore.AETHER_ENDPOINT_TTL_MS - 1L
                ),
                CachedEndpointEntry(
                    endpoint = "162.159.192.41:443",
                    protocol = AetherProtocol.MASQUE_H2,
                    rttMs = 50L
                ),
                CachedEndpointEntry(
                    endpoint = "162.159.192.42:443",
                    protocol = AetherProtocol.MASQUE_H2,
                    rttMs = 40L,
                    lastSuccessEpochMs = now + 60_000L
                )
            )
        )

        assertTrue(NetworkCacheStore.usableCachedEndpoints(slot, udpAllowed = true).isEmpty())
        assertEquals(null, NetworkCacheStore.selectBestCachedEndpoint(slot, udpAllowed = true))
    }

    @Test
    fun `manual AutoPilot cache step uses the supplied clock and skips expired winners`() {
        val now = 5_000_000L
        val networkHash = "2244aabb6688ccdd"
        val db = NetworkCacheStore.upsertSuccessPure(
            NetworkCacheDatabase(), networkHash, "Wi-Fi", "162.159.192.50:443",
            AetherProtocol.MASQUE_H2, 90L, now
        )
        val profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H2)
        val settings = GlobalSettings(autoPilotEnabled = false, perIspCacheEnabled = true)

        val freshSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = profile,
            settings = settings,
            diagnosis = null,
            cachedSlot = db.slots.getValue(networkHash),
            nowMs = now + 1L
        )
        assertEquals("manual_isp_cache", freshSteps.first().id)

        val expiredSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = profile,
            settings = settings,
            diagnosis = null,
            cachedSlot = db.slots.getValue(networkHash),
            nowMs = now + NetworkCacheStore.AETHER_ENDPOINT_TTL_MS + 1L
        )
        assertEquals("manual_selected_profile", expiredSteps.first().id)
    }

    @Test
    fun `unknown network cannot gain an Aether endpoint slot`() {
        val identity = NetworkCacheStore.PhysicalNetworkIdentity(
            networkHash = NetworkCacheStore.UNKNOWN_NETWORK_HASH,
            displayLabel = "Unknown Link",
            isCellular = false
        )
        val pureUpdate = NetworkCacheStore.upsertSuccessPure(
            db = NetworkCacheDatabase(),
            networkHash = identity.networkHash,
            networkLabel = identity.displayLabel,
            endpoint = "162.159.192.31:443",
            protocol = AetherProtocol.MASQUE_H2,
            rttMs = 100L,
            nowMs = 4_000_000L
        )
        assertTrue("pure transitions must also reject the unknown sentinel", pureUpdate.slots.isEmpty())

        val directory = Files.createTempDirectory("unknown-network-cache").toFile()
        try {
            NetworkCacheStore.recordSuccess(
                filesDir = directory,
                identity = identity,
                endpoint = "162.159.192.30:443",
                protocol = AetherProtocol.MASQUE_H2,
                rttMs = 100L,
                nowMs = 4_000_000L
            )
            assertTrue(NetworkCacheStore.load(directory).slots.isEmpty())
        } finally {
            directory.deleteRecursively()
        }
    }
}
