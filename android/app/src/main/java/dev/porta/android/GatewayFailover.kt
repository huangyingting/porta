package dev.porta.android

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** One endpoint of one gateway in a profile. */
internal data class GatewayCandidate(val server: String, val address: String)

/** How long a latency probe waits for one endpoint. */
internal const val GATEWAY_PROBE_TIMEOUT_MILLIS = 1500

/**
 * Orders candidates fastest first. Endpoints that did not answer follow in
 * their listed order, so failover still reaches them.
 */
internal fun orderCandidates(
    candidates: List<GatewayCandidate>,
    latencies: List<Long?>,
): List<GatewayCandidate> = candidates.indices
    .sortedWith(compareBy({ latencies.getOrNull(it) == null }, { latencies.getOrNull(it) ?: 0L }, { it }))
    .map { candidates[it] }

/** Measures every candidate's TCP connect time concurrently. */
internal fun probeCandidates(
    candidates: List<GatewayCandidate>,
    connect: (GatewayCandidate) -> Long?,
): List<Long?> {
    if (candidates.size < 2) return candidates.map { null }
    val executor = Executors.newFixedThreadPool(minOf(candidates.size, 8))
    return try {
        executor.invokeAll(
            candidates.map { candidate -> Callable { runCatching { connect(candidate) }.getOrNull() } },
            GATEWAY_PROBE_TIMEOUT_MILLIS + 500L,
            TimeUnit.MILLISECONDS,
        ).map { future -> runCatching { future.get() }.getOrNull() }
    } finally {
        executor.shutdownNow()
    }
}

/** Parses the backup gateway field: HTTPS origins separated by lines or commas. */
internal fun parseBackupServers(text: String): List<String>? {
    val servers = text.split('\n', ',', ' ').map { it.trim().trimEnd('/') }.filter { it.isNotEmpty() }
    if (servers.size > 7 || servers.any { !isHttpsOrigin(it) }) return null
    return servers.distinct()
}

private val IPV4_LITERAL_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

/**
 * Filters DNS sinkhole, bogon, RFC 1918, CGNAT, and `198.18.0.0/15` fake-IP
 * answers injected by censored UDP/53 resolvers while allowing literal IP
 * gateway URLs and explicit local hostnames (`localhost`, `.local`, `.internal`).
 */
internal fun isUsableResolvedEndpoint(address: InetAddress, host: String): Boolean {
    val cleanHost = host.trim().trimEnd('.').removeSurrounding("[", "]")
    val lower = cleanHost.lowercase(Locale.ROOT)
    val isLiteralIp = IPV4_LITERAL_REGEX.matches(cleanHost) || cleanHost.contains(':')
    val allowLocal = isLiteralIp ||
        lower == "localhost" ||
        lower.endsWith(".localhost") ||
        lower.endsWith(".local") ||
        lower.endsWith(".internal") ||
        lower.endsWith(".lan") ||
        lower.endsWith(".home.arpa")
    if (address.isAnyLocalAddress || address.isMulticastAddress || address.isLinkLocalAddress) {
        return false
    }
    return when (address) {
        is Inet4Address -> {
            val b = address.address
            val o0 = b[0].toInt() and 0xff
            val o1 = b[1].toInt() and 0xff
            val o2 = b[2].toInt() and 0xff
            if (o0 == 0 || o0 >= 240 || (o0 == 255 && o1 == 255 && o2 == 255 && (b[3].toInt() and 0xff) == 255)) {
                return false
            }
            val isCgnat = o0 == 100 && (o1 and 0xc0) == 64
            val isBenchmark = o0 == 198 && (o1 == 18 || o1 == 19)
            val isIetfProtocol = o0 == 192 && o1 == 0 && o2 == 0
            allowLocal || !(address.isLoopbackAddress || address.isSiteLocalAddress || isCgnat || isBenchmark || isIetfProtocol)
        }
        is Inet6Address -> {
            val b = address.address
            val s0 = ((b[0].toInt() and 0xff) shl 8) or (b[1].toInt() and 0xff)
            val s1 = ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
            val s2 = ((b[4].toInt() and 0xff) shl 8) or (b[5].toInt() and 0xff)
            val s3 = ((b[6].toInt() and 0xff) shl 8) or (b[7].toInt() and 0xff)
            val s4 = ((b[8].toInt() and 0xff) shl 8) or (b[9].toInt() and 0xff)
            val s5 = ((b[10].toInt() and 0xff) shl 8) or (b[11].toInt() and 0xff)
            val isNat64Wkp = s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0
            val isNat64Local = s0 == 0x0064 && s1 == 0xff9b && s2 == 1 && s4 == 0 && s5 == 0
            if (isNat64Wkp || isNat64Local) {
                val embeddedV4 = InetAddress.getByAddress(byteArrayOf(b[12], b[13], b[14], b[15]))
                return isUsableResolvedEndpoint(embeddedV4, host)
            }
            val isDiscard = s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0
            if (isDiscard) return false
            val isUniqueLocal = (s0 and 0xfe00) == 0xfc00
            allowLocal || !(address.isLoopbackAddress || isUniqueLocal)
        }
        else -> false
    }
}

