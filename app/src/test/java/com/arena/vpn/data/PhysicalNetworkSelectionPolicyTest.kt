package com.arena.vpn.data

import org.junit.Assert.assertEquals
import org.junit.Test

class PhysicalNetworkSelectionPolicyTest {

    @Test
    fun `validated route outranks unvalidated active route`() {
        val selected = PhysicalNetworkSelectionPolicy.select(
            listOf(
                PhysicalNetworkCandidate(
                    value = "active-unvalidated-wifi",
                    isValidated = false,
                    transportPriority = 30,
                    isActive = true,
                    networkHandle = 1L
                ),
                PhysicalNetworkCandidate(
                    value = "validated-cellular",
                    isValidated = true,
                    transportPriority = 10,
                    isActive = false,
                    networkHandle = 2L
                )
            )
        )

        assertEquals("validated-cellular", selected)
    }

    @Test
    fun `transport and active preferences preserve existing score ordering`() {
        val selected = PhysicalNetworkSelectionPolicy.select(
            listOf(
                PhysicalNetworkCandidate("cellular", true, 10, false, 1L),
                PhysicalNetworkCandidate("wifi", true, 30, false, 2L),
                PhysicalNetworkCandidate("active-ethernet", true, 40, true, 3L)
            )
        )

        assertEquals("active-ethernet", selected)
    }

    @Test
    fun `equal scores choose lowest stable network handle independent of list order`() {
        val highHandle = PhysicalNetworkCandidate("network-high", true, 30, false, 12L)
        val lowHandle = PhysicalNetworkCandidate("network-low", true, 30, false, 4L)

        assertEquals(
            "network-low",
            PhysicalNetworkSelectionPolicy.select(listOf(highHandle, lowHandle))
        )
        assertEquals(
            "network-low",
            PhysicalNetworkSelectionPolicy.select(listOf(lowHandle, highHandle))
        )
    }

    @Test
    fun `empty candidate set has no selected network`() {
        assertEquals(
            null,
            PhysicalNetworkSelectionPolicy.select(emptyList<PhysicalNetworkCandidate<String>>())
        )
    }
}
