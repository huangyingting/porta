package dev.porta.android

/** A destination prefix the gateway routes through the tunnel. */
internal data class RoutePrefix(val address: String, val prefixLength: Int) {
    val isIPv6: Boolean
        get() = address.contains(':')

    override fun toString(): String = "$address/$prefixLength"
}

/** Destinations the gateway tunnels; no routes means a full tunnel. */
internal data class TunnelRouting(
    val routes: List<RoutePrefix> = emptyList(),
    val dnsDomains: List<String> = emptyList(),
    val excludedRoutes: List<RoutePrefix> = emptyList(),
) {
    val isFullTunnel: Boolean
        get() = routes.isEmpty()

    /**
     * Android has no per-domain resolver for a VPN, so a split tunnel uses the
     * tunnel resolver only when the gateway advertises DNS domains.
     */
    val usesTunnelDns: Boolean
        get() = isFullTunnel || dnsDomains.isNotEmpty()
}

/** Parses a single IPv4 or IPv6 CIDR prefix such as `1.2.3.4/32` or `2001:db8::/32`. */
internal fun parseRoutePrefix(raw: String): RoutePrefix? {
    val parts = raw.trim().split('/')
    if (parts.size != 2) return null
    val maximum = when {
        parseIPv4Address(parts[0]) != null -> 32
        parseIPv6Address(parts[0]) != null -> 128
        else -> return null
    }
    val length = parts[1].toIntOrNull()?.takeIf { it in 1..maximum } ?: return null
    return RoutePrefix(parts[0], length)
}

/**
 * Parses the native bridge's `route,route|domain,domain[|excluded,excluded]`
 * encoding. Malformed input yields null because guessing a split could leak
 * traffic.
 */
internal fun parseTunnelRouting(value: String): TunnelRouting? {
    val fields = value.split('|')
    if (fields.size != 2 && fields.size != 3) return null
    fun parsePrefixList(raw: String): List<RoutePrefix>? {
        return raw.split(',').filter { it.isNotEmpty() }.map { route ->
            val parts = route.split('/')
            if (parts.size != 2) return null
            val maximum = when {
                parseIPv4Address(parts[0]) != null -> 32
                parseIPv6Address(parts[0]) != null -> 128
                else -> return null
            }
            val length = parts[1].toIntOrNull()?.takeIf { it in 1..maximum } ?: return null
            RoutePrefix(parts[0], length)
        }
    }
    val routes = parsePrefixList(fields[0]) ?: return null
    val domains = fields[1].split(',').filter { it.isNotEmpty() }
    val excludedRoutes = if (fields.size == 3) {
        parsePrefixList(fields[2]) ?: return null
    } else {
        emptyList()
    }
    val ipv4Routes = routes.count { !it.isIPv6 }
    if ((domains.isNotEmpty() || routes.isNotEmpty()) && ipv4Routes == 0) return null
    if (routes.isNotEmpty() && excludedRoutes.isNotEmpty()) return null
    return TunnelRouting(routes, domains, excludedRoutes)
}

/**
 * Prefixes covering the whole IPv4 or IPv6 space except [excluded], so a full
 * tunnel can route around local networks on every Android version.
 */
internal fun routesExcluding(ipv6: Boolean, excluded: List<RoutePrefix>): List<RoutePrefix> {
    val bits = if (ipv6) 128 else 32
    data class Hole(
        val start: java.math.BigInteger,
        val end: java.math.BigInteger,
        val prefixLength: Int,
    )
    val holes = excluded.filter { it.isIPv6 == ipv6 }.mapNotNull { prefix ->
        val address = addressBytes(prefix.address) ?: return@mapNotNull null
        if (prefix.prefixLength !in 0..bits) return@mapNotNull null
        val raw = java.math.BigInteger(1, address)
        val hostBits = bits - prefix.prefixLength
        val alignedStart = if (hostBits == 0) raw else raw.shiftRight(hostBits).shiftLeft(hostBits)
        val holeEnd = alignedStart + java.math.BigInteger.ONE.shiftLeft(hostBits)
        Hole(alignedStart, holeEnd, prefix.prefixLength)
    }
    val routes = mutableListOf<RoutePrefix>()
    fun cover(start: java.math.BigInteger, length: Int, candidates: List<Hole>) {
        val size = java.math.BigInteger.ONE.shiftLeft(bits - length)
        val end = start + size
        val overlapping = candidates.filter { hole -> hole.start < end && start < hole.end }
        when {
            overlapping.isEmpty() -> routes += RoutePrefix(formatAddress(start, bits), length)
            overlapping.any { hole -> hole.prefixLength <= length && start >= hole.start } -> Unit
            length >= bits -> Unit
            else -> {
                val half = start + size.shiftRight(1)
                cover(start, length + 1, overlapping)
                cover(half, length + 1, overlapping)
            }
        }
    }
    cover(java.math.BigInteger.ZERO, 0, holes)
    return routes
}

/**
 * The network of an interface address when it is private (RFC 1918,
 * link-local, or IPv6 unique local) and does not contain [keep], the
 * tunnel's own addresses.
 */
internal fun localNetworkPrefix(address: ByteArray, prefixLength: Int, keep: List<ByteArray>): RoutePrefix? {
    val bits = address.size * 8
    if (bits != 32 && bits != 128 || prefixLength !in (if (bits == 32) 8 else 48)..bits) return null
    val first = address[0].toInt() and 0xff
    val second = address[1].toInt() and 0xff
    val private = if (bits == 32) {
        first == 10 || (first == 172 && second in 16..31) || (first == 192 && second == 168) ||
            (first == 169 && second == 254)
    } else {
        first and 0xfe == 0xfc
    }
    if (!private) return null
    val mask = java.math.BigInteger.ONE.shiftLeft(bits).subtract(java.math.BigInteger.ONE)
        .xor(java.math.BigInteger.ONE.shiftLeft(bits - prefixLength).subtract(java.math.BigInteger.ONE))
    val network = java.math.BigInteger(1, address).and(mask)
    if (keep.any { it.size == address.size && java.math.BigInteger(1, it).and(mask) == network }) return null
    return RoutePrefix(formatAddress(network, bits), prefixLength)
}

private fun addressBytes(value: String): ByteArray? = parseIPv4Address(value) ?: parseIPv6Address(value)

private fun formatAddress(value: java.math.BigInteger, bits: Int): String {
    val bytes = ByteArray(bits / 8)
    val raw = value.toByteArray()
    for (index in raw.indices.reversed()) {
        val target = bytes.size - (raw.size - index)
        if (target >= 0) bytes[target] = raw[index]
    }
    return if (bits == 32) {
        bytes.joinToString(".") { (it.toInt() and 0xff).toString() }
    } else {
        java.net.InetAddress.getByAddress(bytes).hostAddress.orEmpty()
    }
}
