package dev.porta.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class GatewayFailoverTest {
    @Test
    fun fasterCandidatesComeFirstAndSilentOnesLast() {
        val candidates = listOf(
            GatewayCandidate("https://a.example", "192.0.2.1"),
            GatewayCandidate("https://b.example", "192.0.2.2"),
            GatewayCandidate("https://c.example", "192.0.2.3"),
            GatewayCandidate("https://d.example", "192.0.2.4"),
        )
        assertEquals(
            listOf(candidates[2], candidates[0], candidates[1], candidates[3]),
            orderCandidates(candidates, listOf(80L, null, 5L, null)),
        )
        val probed = probeCandidates(candidates) { candidate ->
            if (candidate.address.endsWith("2")) error("unreachable") else candidate.address.last().code.toLong()
        }
        assertNull(probed[1])
        assertEquals(listOf(candidates[0], candidates[2], candidates[3], candidates[1]), orderCandidates(candidates, probed))
    }

    @Test
    fun congestionCushionedScoreSteersAwayFromHotEdgeWithinRegionalBand() {
        val hotEdge = GatewayCandidate("https://hk-hot.example", "192.0.2.10", weight = 15)
        val coldEdge = GatewayCandidate("https://sg-cold.example", "192.0.2.11", weight = 100)
        val farEdge = GatewayCandidate("https://eu-far.example", "192.0.2.12", weight = 100)
        val ordered = orderCandidates(
            listOf(hotEdge, coldEdge, farEdge),
            listOf(40L, 55L, 250L),
            randomDouble = { 0.5 },
        )
        assertEquals(listOf(coldEdge, hotEdge, farEdge), ordered)
    }

    @Test
    fun backupServersAreHttpsOriginsWithoutDuplicates() {
        assertEquals(
            listOf("https://b.example:8443", "https://c.example"),
            parseBackupServers(" https://b.example:8443/,\nhttps://c.example  https://c.example"),
        )
        assertEquals(emptyList<String>(), parseBackupServers(""))
        assertNull(parseBackupServers("http://b.example"))
        assertNull(parseBackupServers((1..8).joinToString(",") { "https://g$it.example" }))
    }

    @Test
    fun filtersSinkholeAndFakeIpDnsAnswersWhileAllowingIpLiterals() {
        for (poisoned in listOf(
            "0.0.0.0",
            "127.0.0.1",
            "10.1.2.3",
            "100.64.0.9",
            "198.18.0.5",
            "240.0.0.1",
            "::",
            "::1",
            "fd00::1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::198.18.0.5",
            "64:ff9b:1::10.0.0.1",
        )) {
            val addr = java.net.InetAddress.getByName(poisoned)
            org.junit.Assert.assertFalse(
                "expected $poisoned to be rejected for public gateway hostname",
                isUsableResolvedEndpoint(addr, "hk1.porta-edge.io"),
            )
        }
        org.junit.Assert.assertTrue(
            isUsableResolvedEndpoint(java.net.InetAddress.getByName("64:ff9b::198.51.100.42"), "hk1.porta-edge.io"),
        )
        org.junit.Assert.assertTrue(
            isUsableResolvedEndpoint(java.net.InetAddress.getByName("198.51.100.42"), "hk1.porta-edge.io"),
        )
        org.junit.Assert.assertTrue(
            isUsableResolvedEndpoint(java.net.InetAddress.getByName("10.66.0.1"), "10.66.0.1"),
        )
        org.junit.Assert.assertTrue(
            isUsableResolvedEndpoint(java.net.InetAddress.getByName("127.0.0.1"), "localhost"),
        )
    }
}
