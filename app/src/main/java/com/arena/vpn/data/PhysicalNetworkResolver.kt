package com.arena.vpn.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.os.Build
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** Android boundary adapter for resolving the selected physical route and its private identity. */
internal object PhysicalNetworkResolver {
    internal fun unknownNetworkIdentity(
        networkHandle: Long = 0L,
        hasIpv6Route: Boolean = false
    ) = NetworkCacheStore.PhysicalNetworkIdentity(
        networkHash = NetworkCacheStore.UNKNOWN_NETWORK_HASH,
        displayLabel = "Unknown Link",
        isCellular = false,
        hasIpv6Route = hasIpv6Route,
        physicalNetworkHandle = networkHandle
    )

    /**
     * During validation/handover, an unvalidated active network must not short-circuit selection
     * and hide a different validated physical route. It remains a candidate if nothing better exists.
     */
    internal fun canUseActivePhysicalNetworkImmediately(
        isVpn: Boolean,
        hasInternet: Boolean,
        isValidated: Boolean
    ): Boolean = !isVpn && hasInternet && isValidated

    /** LinkProperties route evidence is independent of a transient NetworkCapabilities snapshot. */
    internal fun ipv6RoutePresent(
        linkAddresses: Iterable<InetAddress>,
        hasDefaultV6Gateway: Boolean
    ): Boolean = hasDefaultV6Gateway || linkAddresses.any { address ->
        address is Inet6Address &&
            !address.isLinkLocalAddress && !address.isLoopbackAddress && !address.isMulticastAddress
    }

    private fun hasIpv6RouteHint(link: LinkProperties?): Boolean = runCatching {
        ipv6RoutePresent(
            linkAddresses = link?.linkAddresses.orEmpty().map { it.address },
            hasDefaultV6Gateway = link?.routes.orEmpty().any { route ->
                route.isDefaultRoute && route.gateway is Inet6Address
            }
        )
    }.getOrDefault(false)

    /**
     * Resolve the actual default physical link when there is no VPN. When a VPN owns Android's
     * default network, prefer a validated non-VPN link deterministically rather than allowing
     * `allNetworks` iteration order to decide which ISP's cache is consulted.
     */
    @Suppress("DEPRECATION")
    fun findPrimaryPhysicalNetwork(context: Context): Network? {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val active = runCatching { cm.activeNetwork }.getOrNull()
        val activeCaps = active?.let { runCatching { cm.getNetworkCapabilities(it) }.getOrNull() }
        if (active != null && activeCaps != null && canUseActivePhysicalNetworkImmediately(
                isVpn = activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                hasInternet = activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                isValidated = activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            )
        ) {
            return active
        }

        val candidates = buildList {
            active?.let(::add)
            addAll(runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList()))
        }.distinct().mapNotNull { network ->
            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ) return@mapNotNull null
            val transportPriority = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 40
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 30
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10
                else -> 5
            }
            PhysicalNetworkCandidate(
                value = network,
                isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                transportPriority = transportPriority,
                isActive = network == active,
                networkHandle = runCatching { network.networkHandle }.getOrDefault(0L)
            )
        }
        return PhysicalNetworkSelectionPolicy.select(candidates)
    }

    /**
     * Returns true strictly when the selected underlying physical link is Wi-Fi, even while
     * Android's `tun0` VPN interface is active.
     */
    fun isPhysicalWifiActive(context: Context): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val physicalNet = findPrimaryPhysicalNetwork(context) ?: return false
        val caps = runCatching { cm.getNetworkCapabilities(physicalNet) }.getOrNull() ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
    }

    /**
     * Returns one canonical, hashed identity for the selected physical route. Wi-Fi SSID/BSSID
     * are inputs to the digest but never enter the stored label; a carrier name/code may appear
     * in the human-readable local label. `physicalNetworkHandle` is deliberately separate and
     * ephemeral so it can detect a handover without changing the persistent key on reconnection.
     */
    @Suppress("DEPRECATION")
    fun identifyPhysicalNetwork(context: Context): NetworkCacheStore.PhysicalNetworkIdentity {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return unknownNetworkIdentity()
        val physicalNet = findPrimaryPhysicalNetwork(context)
        if (physicalNet == null) {
            // If the active link is explicitly non-VPN but is not currently advertising Internet,
            // preserve its route hint while keeping the identity non-cacheable. If capabilities
            // are unavailable (or identify a VPN), do not attribute that link's routes to a
            // physical network; Smart Sense still probes the wire independently of this hint.
            val active = runCatching { cm.activeNetwork }.getOrNull() ?: return unknownNetworkIdentity()
            val activeCaps = runCatching { cm.getNetworkCapabilities(active) }.getOrNull()
            if (activeCaps == null || activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return unknownNetworkIdentity()
            }
            val activeHandle = runCatching { active.networkHandle }.getOrDefault(0L)
            val activeLink = runCatching { cm.getLinkProperties(active) }.getOrNull()
            return unknownNetworkIdentity(activeHandle, hasIpv6RouteHint(activeLink))
        }
        val physicalHandle = runCatching { physicalNet.networkHandle }.getOrDefault(0L)
        val caps = runCatching { cm.getNetworkCapabilities(physicalNet) }.getOrNull()
        val link = runCatching { cm.getLinkProperties(physicalNet) }.getOrNull()
        // Capabilities and LinkProperties can be observed between separate callbacks during a
        // handover. Keep route evidence even when the capability snapshot is temporarily absent;
        // callers may run an uncached live probe, but must not treat this as a cache identity.
        val hasIpv6Route = hasIpv6RouteHint(link)
        if (caps == null) return unknownNetworkIdentity(physicalHandle, hasIpv6Route)
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return unknownNetworkIdentity(physicalHandle)
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            return unknownNetworkIdentity(physicalHandle, hasIpv6Route)
        }

        val isCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        val isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        val linkMtu = runCatching { link?.mtu ?: 0 }.getOrDefault(0).coerceAtLeast(0)
        val defaultGateways = link?.routes.orEmpty()
            .filter { it.isDefaultRoute }
            .mapNotNull { it.gateway?.hostAddress?.trim()?.takeIf { address -> address.isNotEmpty() && address != "0.0.0.0" && address != "::" } }
            .distinct().sorted()
        val dnsList = link?.dnsServers.orEmpty()
            .mapNotNull { it.hostAddress?.trim()?.takeIf { address -> address.isNotEmpty() } }
            .distinct().sorted()
        val interfaceName = link?.interfaceName.orEmpty()
        val defaultV4Gw = link?.routes.orEmpty()
            .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress?.takeIf { it.isNotEmpty() && it != "0.0.0.0" }.orEmpty()
        if (isCellular) {
            val telephony = context.getSystemService(TelephonyManager::class.java)
            val operator = runCatching { telephony?.networkOperator.orEmpty().trim() }.getOrDefault("")
            val operatorName = runCatching { telephony?.networkOperatorName.orEmpty().trim() }.getOrDefault("")
            val dataSubId = runCatching { SubscriptionManager.getDefaultDataSubscriptionId() }
                .getOrDefault(SubscriptionManager.INVALID_SUBSCRIPTION_ID)
            val stableCarrier = buildList {
                operator.takeIf { it.isNotBlank() }?.let { add("mccmnc=$it") }
                if (dataSubId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) add("sub=$dataSubId")
                if (isEmpty()) operatorName.takeIf { it.isNotBlank() }?.let { add("carrier=$it") }
            }.joinToString("|")
            val fallback = stableCarrier.isBlank()
            if (fallback && interfaceName.isBlank() && defaultGateways.isEmpty() && dnsList.isEmpty()) {
                return unknownNetworkIdentity(physicalHandle, hasIpv6Route)
            }
            val hash = NetworkFingerprintPolicy.fingerprint(
                NetworkFingerprintInput(
                    transport = "cellular",
                    stableNetworkId = stableCarrier,
                    interfaceName = interfaceName.takeIf { fallback }.orEmpty(),
                    defaultGateways = defaultGateways.takeIf { fallback }.orEmpty(),
                    dnsServers = dnsList.takeIf { fallback }.orEmpty(),
                    linkMtu = linkMtu.takeIf { fallback } ?: 0
                )
            )
            val displayCarrier = when {
                operatorName.isNotBlank() -> operatorName.take(18)
                operator.isNotBlank() -> operator
                else -> "#${hash.take(4)}"
            }
            return NetworkCacheStore.PhysicalNetworkIdentity(
                networkHash = hash,
                displayLabel = "Mobile • $displayCarrier",
                isCellular = true,
                isWifi = false,
                isMeteredWifi = false,
                gatewayIpv4 = defaultV4Gw,
                linkMtu = linkMtu,
                hasIpv6Route = hasIpv6Route,
                physicalNetworkHandle = physicalHandle
            )
        }

        val wifiInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { caps.transportInfo as? WifiInfo }.getOrNull()
        } else null
        val ssid = wifiInfo?.ssid.orEmpty().trim().trim('"')
            .takeUnless { it.isBlank() || it.equals("<unknown ssid>", ignoreCase = true) }
        val wifiNetworkId = wifiInfo?.networkId?.takeIf { it >= 0 }
        val bssid = wifiInfo?.bssid.orEmpty().trim()
            .takeUnless { it.isBlank() || it.equals("02:00:00:00:00:00", ignoreCase = true) }
        val stableNetworkId = when {
            ssid != null && wifiNetworkId != null -> "ssid=$ssid|config=$wifiNetworkId"
            ssid != null -> "ssid=$ssid"
            wifiNetworkId != null -> "config=$wifiNetworkId"
            bssid != null -> "bssid=$bssid"
            else -> ""
        }

        val kind = when {
            isWifi -> "wifi"
            isEthernet -> "ethernet"
            else -> "other"
        }
        if (stableNetworkId.isBlank() && interfaceName.isBlank() &&
            defaultGateways.isEmpty() && dnsList.isEmpty()
        ) return unknownNetworkIdentity(physicalHandle, hasIpv6Route)
        val hash = NetworkFingerprintPolicy.fingerprint(
            NetworkFingerprintInput(
                transport = kind,
                stableNetworkId = stableNetworkId,
                interfaceName = interfaceName,
                defaultGateways = defaultGateways,
                dnsServers = dnsList,
                linkMtu = linkMtu
            )
        )
        val labelPrefix = when {
            isWifi -> "Wi-Fi"
            isEthernet -> "Ethernet"
            else -> "Network"
        }
        return NetworkCacheStore.PhysicalNetworkIdentity(
            networkHash = hash,
            displayLabel = "$labelPrefix • #${hash.take(4)}",
            isCellular = false,
            isWifi = isWifi,
            isMeteredWifi = isWifi && isMetered,
            gatewayIpv4 = defaultV4Gw.ifEmpty { defaultGateways.firstOrNull { '.' in it }.orEmpty() },
            dnsServers = dnsList,
            linkMtu = linkMtu,
            hasIpv6Route = hasIpv6Route,
            physicalNetworkHandle = physicalHandle
        )
    }

}
