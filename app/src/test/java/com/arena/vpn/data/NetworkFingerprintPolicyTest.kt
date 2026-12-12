package com.arena.vpn.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class NetworkFingerprintPolicyTest {

    @Test
    fun `short sha256 is stable lowercase hex for the first eight bytes`() {
        assertEquals("ba7816bf8f01cfea", NetworkFingerprintPolicy.sha256Short("abc"))
        assertEquals(16, NetworkFingerprintPolicy.sha256Short("abc").length)
    }

    @Test
    fun `fingerprint normalizes transport address order and duplicate hints`() {
        val first = NetworkFingerprintInput(
            transport = " Wi-Fi ",
            stableNetworkId = " Home WiFi ",
            interfaceName = " WLAN0 ",
            defaultGateways = listOf("192.168.1.1", "FE80::1", "192.168.1.1"),
            dnsServers = listOf("1.1.1.1", "8.8.8.8"),
            linkMtu = 1500
        )
        val reordered = NetworkFingerprintInput(
            transport = "wifi",
            stableNetworkId = "Home WiFi",
            interfaceName = "wlan0",
            defaultGateways = listOf("fe80::1", "192.168.1.1"),
            dnsServers = listOf("8.8.8.8", "1.1.1.1", "1.1.1.1"),
            linkMtu = 1500
        )

        assertEquals(
            NetworkFingerprintPolicy.fingerprint(first),
            NetworkFingerprintPolicy.fingerprint(reordered)
        )
    }

    @Test
    fun `length prefixes keep field and list boundaries distinct`() {
        val fieldBoundaryA = NetworkFingerprintInput(
            transport = "wifi",
            stableNetworkId = "x|y",
            interfaceName = "z"
        )
        val fieldBoundaryB = NetworkFingerprintInput(
            transport = "wifi",
            stableNetworkId = "x",
            interfaceName = "y|z"
        )
        val listBoundaryA = NetworkFingerprintInput(
            transport = "wifi",
            defaultGateways = listOf("a|b", "c")
        )
        val listBoundaryB = NetworkFingerprintInput(
            transport = "wifi",
            defaultGateways = listOf("a", "b|c")
        )

        assertNotEquals(
            NetworkFingerprintPolicy.fingerprint(fieldBoundaryA),
            NetworkFingerprintPolicy.fingerprint(fieldBoundaryB)
        )
        assertNotEquals(
            NetworkFingerprintPolicy.fingerprint(listBoundaryA),
            NetworkFingerprintPolicy.fingerprint(listBoundaryB)
        )
    }

    @Test
    fun `negative mtu is canonicalized to zero`() {
        val base = NetworkFingerprintInput(transport = "cellular", stableNetworkId = "carrier")

        assertEquals(
            NetworkFingerprintPolicy.fingerprint(base),
            NetworkFingerprintPolicy.fingerprint(base.copy(linkMtu = -1))
        )
    }
}
