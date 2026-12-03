package dev.porta.android

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** One endpoint of one gateway in a profile. */
internal data class GatewayCandidate(
    val server: String,
    val address: String,
    val weight: Int = 100,
)

/** How long a latency probe waits for one endpoint. */
internal const val GATEWAY_PROBE_TIMEOUT_MILLIS = 1500
private const val LATENCY_BAND_MS = 35L
private const val MAX_LOAD_CUSHION_MS = 36.0

/**
 * Orders candidates fastest first with smooth congestion-cushioned RTT band
 * scoring (`weight = 0` standby/drain last among positive-weight nodes).
 * Endpoints that did not answer follow in their listed order so failover
 * still reaches them.
 */
internal fun orderCandidates(
    candidates: List<GatewayCandidate>,
    latencies: List<Long?>,
    randomDouble: () -> Double = { java.util.concurrent.ThreadLocalRandom.current().nextDouble() },
): List<GatewayCandidate> {
    if (candidates.size < 2) return candidates
    val positiveWeights = candidates.map { it.weight.coerceAtLeast(0) }
    val hasPositive = positiveWeights.any { it > 0 }
    if (!hasPositive) {
        return candidates.indices
            .sortedWith(compareBy({ latencies.getOrNull(it) == null }, { latencies.getOrNull(it) ?: 0L }, { it }))
            .map { candidates[it] }
    }
    val maxReachableWeight = candidates.indices
        .filter { latencies.getOrNull(it) != null && positiveWeights[it] > 0 }
        .maxOfOrNull { positiveWeights[it] }
        ?.coerceAtLeast(1)
        ?: positiveWeights.max().coerceAtLeast(1)
    val minRtt = latencies.filterNotNull().minOrNull()

    data class Ranked(
        val index: Int,
        val tier: Int,
        val score: Double,
    )

    val ranked = candidates.indices.map { idx ->
        val w = positiveWeights[idx]
        val rtt = latencies.getOrNull(idx)
        val u = randomDouble().coerceIn(1e-9, 0.999999999)
        when {
            w > 0 && rtt != null -> {
                val baseRtt = minRtt ?: rtt
                val band = ((rtt - baseRtt).coerceAtLeast(0L) / LATENCY_BAND_MS)
                val normalizedWeight = (w.toDouble() / maxReachableWeight.toDouble()).coerceIn(0.01, 1.0)
                val loadPenaltyMs = (1.0 - normalizedWeight) * MAX_LOAD_CUSHION_MS
                val jitterScore = (-kotlin.math.ln(u) / w.coerceAtLeast(1).toDouble()).coerceAtMost(0.45)
                Ranked(idx, 0, rtt.toDouble() + band * 12.0 + loadPenaltyMs + jitterScore)
            }
            w > 0 -> Ranked(idx, 1, idx.toDouble())
            rtt != null -> Ranked(idx, 2, rtt.toDouble())
            else -> Ranked(idx, 3, idx.toDouble())
        }
    }
    return ranked
        .sortedWith(compareBy<Ranked> { it.tier }.thenBy { it.score }.thenBy { it.index })
        .map { candidates[it.index] }
}

/** Measures every candidate's TCP connect time concurrently with bounded parallelism and pre-dial pacing jitter. */
internal fun probeCandidates(
    candidates: List<GatewayCandidate>,
    connect: (GatewayCandidate) -> Long?,
): List<Long?> {
    if (candidates.size < 2) return candidates.map { null }
    val executor = Executors.newFixedThreadPool(minOf(candidates.size, 6)) { runnable ->
        Thread(runnable, "porta-gw-probe").apply { isDaemon = true }
    }
    return try {
        executor.invokeAll(
            candidates.mapIndexed { idx, candidate ->
                Callable {
                    runCatching {
                        if (idx > 0) {
                            Thread.sleep(java.util.concurrent.ThreadLocalRandom.current().nextLong(0L, 13L))
                        }
                        connect(candidate)
                    }.getOrNull()
                }
            },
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

internal fun shouldMigrateDrainingGateway(
    activeServer: String,
    candidates: List<portamobile.ResolvedEndpoint>,
): Boolean {
    if (activeServer.isBlank()) return false
    val activeKey = normalizeGatewayOrigin(activeServer)
    val activeHealthy = candidates.any { candidate ->
        normalizeGatewayOrigin(candidate.server) == activeKey && candidate.weight > 0
    }
    if (activeHealthy) return false
    return candidates.any { candidate ->
        normalizeGatewayOrigin(candidate.server) != activeKey && candidate.weight > 0
    }
}

private fun normalizeGatewayOrigin(raw: String): String {
    return try {
        val uri = java.net.URI(raw.trim())
        val scheme = uri.scheme?.lowercase() ?: return raw.trim().trimEnd('/').lowercase()
        val host = uri.host?.lowercase() ?: return raw.trim().trimEnd('/').lowercase()
        val port = when {
            uri.port > 0 -> uri.port
            scheme == "https" -> 443
            scheme == "http" -> 80
            else -> -1
        }
        if (port > 0) "$scheme://$host:$port" else "$scheme://$host"
    } catch (_: Exception) {
        raw.trim().trimEnd('/').lowercase()
    }
}

