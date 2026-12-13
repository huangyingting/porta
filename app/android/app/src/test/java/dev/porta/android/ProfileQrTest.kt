package dev.porta.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URLEncoder
import java.util.UUID

class ProfileQrTest {
    @Test
    fun parsesFormEscapingAndUnicodeNameWithoutChangingCredentials() {
        val token = "one two+three/=&?%~"
        val profile = ProfileQr.parse(uri(token = token, name = "家庭 + café"))!!
        assertEquals("https://vpn.example.com:8443", profile.server)
        assertEquals(token, profile.token)
        assertEquals("家庭 + café", profile.name)
    }

    @Test
    fun acceptsAnyParameterOrderAndPercentEncodedKeys() {
        val profile = ProfileQr.parse("porta://profile?token=abc&%73erver=https%3A%2F%2Fvpn.example.com&v=1")!!
        assertEquals("abc", profile.token)
        assertEquals("vpn.example.com", profile.name)
    }

    @Test
    fun defaultsOnlyMissingOrEmptyNames() {
        assertEquals("vpn.example.com", ProfileQr.parse(uri(name = null))!!.name)
        assertEquals("vpn.example.com", ProfileQr.parse(uri(name = ""))!!.name)
        assertEquals("example.com", ProfileQr.parse(uri(server = "https://www.example.com/"))!!.name)
        assertNull(ProfileQr.parse(uri(name = " ")))
    }

    @Test
    fun acceptsHttpsOriginsIncludingIpv6AndPortBoundaries() {
        for (server in listOf("https://example.com", "https://example.com/", "https://example.com:1",
            "https://example.com:65535/", "https://[2001:db8::1]:8443")) {
            assertEquals(server, ProfileQr.parse(uri(server = server))!!.server)
        }
    }

    @Test
    fun rejectsNonHttpsAndNonOriginServers() {
        for (server in listOf("", "http://example.com", "HTTPS://example.com", "example.com",
            "https://user:pass@example.com", "https://example.com/path", "https://example.com//",
            "https://example.com?x=1", "https://example.com#fragment", "https://example.com?",
            "https://example.com#", "https://example.com:0", "https://example.com:65536",
            "https://example.com:-1", "https://example.com:abc", "https://example.com:",
            "https://[::1]:", "https:///example.com",
            " https://example.com", "https://example.com ", "https://example.com\n")) {
            assertNull(server, ProfileQr.parse(uri(server = server)))
        }
    }

    @Test
    fun rejectsUnexpectedUriStructure() {
        val query = "?v=1&server=https%3A%2F%2Fexample.com&token=abc"
        for (prefix in listOf("https://profile", "PORTA://profile", "porta://PROFILE",
            "porta://other", "porta://user@profile", "porta://profile:1", "porta://profile:",
            "porta://profile/", "porta://profile/path", "porta:profile", "porta:///profile",
            "porta://%70rofile")) {
            assertNull(prefix, ProfileQr.parse(prefix + query))
        }
        assertNull(ProfileQr.parse(uri() + "#"))
        assertNull(ProfileQr.parse(uri() + "#anything"))
        assertNull(ProfileQr.parse(" " + uri()))
        assertNull(ProfileQr.parse(uri() + "\n"))
    }

    @Test
    fun rejectsMissingUnknownAndDuplicateParameters() {
        for (query in listOf("", "v=1", "server=https%3A%2F%2Fexample.com&token=abc",
            "v=1&token=abc", "v=1&server=https%3A%2F%2Fexample.com")) {
            assertNull(ProfileQr.parse("porta://profile?$query"))
        }
        for (suffix in listOf("&v=1", "&token=def", "&server=https%3A%2F%2Fother.com", "&name=other",
            "&%74oken=def", "&clientId=remote", "&client_id=remote", "&device_id=remote", "&android_id=remote", "&autoConnect=true",
            "&insecure=true", "&x=1", "&", "&&", "&=x", "&broken")) {
            assertNull(suffix, ProfileQr.parse(uri(name = "Test") + suffix))
        }
        for (version in listOf("", "0", "2", "01", "1.0", " 1", "1 ")) {
            assertNull(ProfileQr.parse(uri().replace("v=1", "v=${encode(version)}")))
        }
    }

    @Test
    fun rejectsMalformedEscapesUtf8AndRawNonAscii() {
        for (encoded in listOf("%", "%1", "%GG", "%0x", "%80", "%FF", "%C0%AF", "%C1%81",
            "%C3", "%E2%82", "%E2%28%A1", "%ED%A0%80", "%F4%90%80%80", "%F5%80%80%80")) {
            assertNull(encoded, ProfileQr.parse(uri() + "&name=$encoded"))
        }
        assertNull(ProfileQr.parse(uri() + "&name=café"))
        assertNull(ProfileQr.parse(uri() + "&name=\uD800"))
        assertNull(ProfileQr.parse(uri() + "&%FF=value"))
    }

    @Test
    fun boundsTokenAndRejectsNonPrintableOrTrimmedTokens() {
        assertEquals("x".repeat(512), ProfileQr.parse(uri(token = "x".repeat(512)))!!.token)
        assertNotNull(ProfileQr.parse(uri(token = "!")))
        assertNull(ProfileQr.parse(uri(token = "x".repeat(513))))
        for (token in listOf("", " ", " a", "a ", "\ta", "a\n", "a\rb", "a\u0000b",
            "a\u001fb", "a\u007fb", "aéb")) {
            assertNull(ProfileQr.parse(uri(token = token)))
        }
        assertEquals("a  b", ProfileQr.parse(uri(token = "a  b"))!!.token)
    }

    @Test
    fun boundsNameInUtf8BytesAndRejectsControlsAndSurroundingWhitespace() {
        for (name in listOf("n".repeat(80), "é".repeat(40), "😀".repeat(20))) {
            assertEquals(name, ProfileQr.parse(uri(name = name))!!.name)
        }
        for (name in listOf("n".repeat(81), "é".repeat(41), "😀".repeat(21), " a", "a ",
            "\u2003a", "a\u00a0", "a\tb", "a\nb", "a\u007fb", "a\u0085b", "a\u009fb")) {
            assertNull(ProfileQr.parse(uri(name = name)))
        }
    }

    @Test
    fun boundsServerAndRawPayloadIndependently() {
        val longestServer = "https://" + "a".repeat(504)
        assertEquals(512, longestServer.length)
        assertNotNull(ProfileQr.parse(uri(server = longestServer)))
        assertNull(ProfileQr.parse(uri(server = longestServer + "a")))
        fun rawPayload(length: Int): String {
            val key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + "A".repeat(86)
            var name = "n".repeat(78)
            var base = uri(server = longestServer, token = "a".repeat(512), name = name) +
                "&manifest_key=$key"
            val inlineCap = 8100
            val inlineNeeded = (length - base.length - 600).coerceAtLeast(16)
            val fullChunks = inlineNeeded / inlineCap
            val remChunk = (inlineNeeded % inlineCap).coerceAtLeast(16)
            val manifestPart = buildString {
                repeat(fullChunks) { append("&manifest=inline%3A").append("A".repeat(inlineCap)) }
                append("&manifest=inline%3A").append("A".repeat(remChunk))
            }
            base += manifestPart
            if ((length - base.length) % 2 != 0) {
                name += "n"
                base = uri(server = longestServer, token = "a".repeat(512), name = name) +
                    "&manifest_key=$key" + manifestPart
            }
            val escapes = (length - base.length) / 2
            assertTrue(escapes in 0..512)
            return base.replace("token=" + "a".repeat(512), "token=" + "%61".repeat(escapes) + "a".repeat(512 - escapes))
        }
        val maximum = rawPayload(ProfileQr.MAX_RAW_LENGTH)
        assertEquals(ProfileQr.MAX_RAW_LENGTH, maximum.length)
        assertNotNull(ProfileQr.parse(maximum))
        val tooLong = rawPayload(ProfileQr.MAX_RAW_LENGTH + 1)
        assertEquals(ProfileQr.MAX_RAW_LENGTH + 1, tooLong.length)
        assertNull(ProfileQr.parse(tooLong))
        assertNull(ProfileQr.parse(null))
        assertNull(ProfileQr.parse(""))
        assertNull(ProfileQr.parse("  "))
    }

    @Test
    fun parsesSingleProfileBackupsManifestAndTransportFields() {
        val key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + "A".repeat(86)
        val parsed = ProfileQr.parse(
            uri(name = "Global") +
                "&backup=${encode("https://jp.example.com")}" +
                "&manifest=${encode("https://m.example.com/v1/manifest")}" +
                "&manifest=${encode("dns:_porta.example.com")}" +
                "&manifest_key=$key" +
                "&manifest_secret=s3cr3t" +
                "&doh=auto" +
                "&transport=prefer-h2",
        )!!
        assertEquals(listOf("https://jp.example.com"), parsed.backupServers)
        assertEquals(listOf("https://m.example.com/v1/manifest", "dns:_porta.example.com"), parsed.manifestUrls)
        assertEquals(key, parsed.manifestKey)
        assertEquals("s3cr3t", parsed.manifestSecret)
        assertEquals(listOf("auto"), parsed.dohUrls)
        assertEquals("prefer-h2", parsed.transport)
        val draft = parsed.newProfile()
        assertEquals(listOf("https://jp.example.com"), draft.backupServers)
        assertEquals(listOf("https://m.example.com/v1/manifest", "dns:_porta.example.com"), draft.manifestUrls)
        assertEquals(key, draft.manifestKey)
        assertEquals("s3cr3t", draft.manifestSecret)
        assertEquals(listOf("auto"), draft.dohUrls)
        assertEquals("prefer-h2", draft.transport)
        assertNull(ProfileQr.parse(uri() + "&backup=${encode("https://jp.example.com")}&relay=203.0.113.7:443"))
        assertNull(ProfileQr.parse(uri() + "&manifest=${encode("https://m.example.com/v1/manifest")}"))
        assertNull(ProfileQr.parse(uri() + "&manifest_key=$key"))
        assertNull(ProfileQr.parse(uri() + "&transport=quic"))

        // Manifest-only decentralized profiles omit `server=` and support per-origin relays & ws.
        val manifestOnly = ProfileQr.parse(
            "porta://profile?v=1&token=example-token" +
                "&manifest=${encode("dns:_porta.china.example.com")}" +
                "&manifest_key=$key" +
                "&relay=${encode("https://hk.example.com=203.0.113.7:443")}" +
                "&relay=${encode("https://jp.example.com=198.51.100.8:443")}" +
                "&doh=auto" +
                "&transport=ws",
        )!!.newProfile()
        assertEquals("", manifestOnly.server)
        assertEquals("china.example.com", manifestOnly.name)
        assertEquals("ws", manifestOnly.transport)
        assertEquals(
            listOf(
                "https://hk.example.com=203.0.113.7:443",
                "https://jp.example.com=198.51.100.8:443",
            ),
            manifestOnly.relays,
        )
        assertTrue(manifestOnly.hasEndpointOrManifest())

        val key2 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + "B".repeat(86)
        val rotated = ProfileQr.parse(
            "porta://profile?v=1&token=example-token" +
                "&manifest=${encode("dns:_porta.china.example.com")}" +
                "&manifest_key=${encode("$key,$key2")}" +
                "&ws_path=${encode("/api/v2/realtime")}" +
                "&bypass_china=1" +
                "&exclude=${encode("198.51.100.0/24")}" +
                "&exclude=${encode("2001:db8::/32")}",
        )!!.newProfile()
        assertEquals("$key,$key2", rotated.manifestKey)
        assertEquals("/api/v2/realtime", rotated.wsPath)
        assertTrue(rotated.bypassChina)

        val inlineSeed = "inline:" + "H4sIAAAAAAAA".repeat(80)
        val inlineProfile = ProfileQr.parse(
            "porta://profile?v=1&token=example-token" +
                "&manifest=${encode(inlineSeed)}" +
                "&manifest_key=$key",
        )!!.newProfile()
        assertEquals("", inlineProfile.server)
        assertEquals("Porta", inlineProfile.name)
        assertEquals("Porta Fleet", inlineProfile.displayServerLabel())
        assertEquals(listOf(inlineSeed), inlineProfile.manifestUrls)
        assertNull(
            ProfileQr.parse(
                "porta://profile?v=1&token=example-token&manifest=${encode("inline:short")}&manifest_key=$key",
            ),
        )

        val colonFp = "SHA256:" + List(32) { "AB" }.joinToString(":")
        val cloaked = ProfileQr.parse(
            "porta://profile?v=1&server=${encode("https://203.0.113.10:8443")}" +
                "&token=example-token&sni=${encode("CDN.Example.COM.")}" +
                "&thumbprint=${encode(colonFp)}",
        )!!.newProfile()
        assertEquals("cdn.example.com", cloaked.tlsSni)
        assertEquals("ab".repeat(32), cloaked.thumbprint)
        assertNull(ProfileQr.parse(uri() + "&sni=203.0.113.10"))
        assertNull(ProfileQr.parse(uri() + "&sni=-bad.example.com"))
        assertNull(ProfileQr.parse(uri() + "&thumbprint=not-hex"))
        assertEquals(listOf("198.51.100.0/24", "2001:db8::/32"), rotated.excludeRoutes)
        assertNull(ProfileQr.parse(uri() + "&bypass_china=maybe"))
        assertNull(ProfileQr.parse(uri() + "&ws_path=relative"))
        assertNull(ProfileQr.parse(uri() + "&ws_path=${encode("/v1/../ws")}"))
        assertNull(ProfileQr.parse(uri() + "&ws_path=${encode("/")}"))
        assertNull(ProfileQr.parse(uri() + "&exclude=${encode("0.0.0.0/0")}"))
        assertNull(ProfileQr.parse(uri() + "&exclude=${encode("127.0.0.0/8")}"))

        val sixteenBackups = (1..16).joinToString("") { "&backup=${encode("https://gw$it.example.com")}" }
        assertEquals(16, ProfileQr.parse(uri() + sixteenBackups)!!.backupServers.size)
        val seventeenBackups = sixteenBackups + "&backup=${encode("https://gw17.example.com")}"
        assertNull(ProfileQr.parse(uri() + seventeenBackups))

        // Evasion preset and TLS ECH parameters.
        val validEch = java.util.Base64.getEncoder().encodeToString(byteArrayOf(0x00, 0x04, 0xfe.toByte(), 0x0d, 0x00, 0x00))
        val evaded = ProfileQr.parse(
            uri() + "&evasion=aggressive&tls_ech=auto&ech_config=${encode(validEch)}",
        )!!.newProfile()
        assertEquals("aggressive", evaded.evasion)
        assertEquals("auto", evaded.tlsEch)
        assertEquals(validEch, evaded.echConfig)
        val echAlias = ProfileQr.parse(uri() + "&ech=require")!!.newProfile()
        assertEquals("require", echAlias.tlsEch)
        val echPromoted = ProfileQr.parse(uri() + "&ech_config=${encode(validEch)}")!!.newProfile()
        assertEquals("auto", echPromoted.tlsEch)
        val evasionOff = ProfileQr.parse(uri() + "&evasion=off&ech_config=${encode(validEch)}")!!.newProfile()
        assertEquals("off", evasionOff.evasion)
        assertEquals("off", evasionOff.tlsEch)
        val canonicalAuto = ProfileQr.parse(uri() + "&tls_fragment=auto&quic_evasion=auto&tls_ech=auto")!!.newProfile()
        assertEquals("auto", canonicalAuto.evasion)
        assertEquals("auto", canonicalAuto.tlsEch)
        val canonicalCustom = ProfileQr.parse(
            uri() + "&tls_fragment=sni&tls_sni_mode=hex_punycode&tls_padding=256&quic_evasion=ack_prefix",
        )!!.newProfile()
        assertTrue(canonicalCustom.evasion.startsWith("{"))
        assertEquals(canonicalCustom.evasion, normalizeProfileEvasion(canonicalCustom.evasion))
        assertNull(ProfileQr.parse(uri() + "&tls_padding=9999"))
        assertNull(ProfileQr.parse(uri() + "&tls_sni_mode=bogus"))
        assertNull(ProfileQr.parse(uri() + "&evasion=turbo"))
        assertNull(ProfileQr.parse(uri() + "&tls_ech=strict"))
        assertNull(ProfileQr.parse(uri() + "&tls_ech=auto&ech=off"))
        assertNull(ProfileQr.parse(uri() + "&ech_config=not-valid-b64!!!"))
        assertNull(ProfileQr.parse(uri() + "&ech_config=AAAA"))

        // allow_lan and browser parameters produced by Flutter profile links.
        val lanAndBrowser = ProfileQr.parse(uri() + "&allow_lan=1&browser=firefox")!!.newProfile()
        assertTrue(lanAndBrowser.allowLan)
        val lanOff = ProfileQr.parse(uri() + "&allow_lan=0&browser=chrome")!!.newProfile()
        assertFalse(lanOff.allowLan)
        assertNull(ProfileQr.parse(uri() + "&allow_lan=maybe"))
        assertNull(ProfileQr.parse(uri() + "&browser=ie6"))
    }

    @Test
    fun eachAcceptedScanCreatesOnlyALocalProfileIdAndNeverEnablesAutoConnect() {
        val first = qrProfileDraft(true, uri(name = "Test"))!!
        val second = qrProfileDraft(true, uri(name = "Test"))!!
        assertNotEquals(first.id, second.id)
        assertNotNull(UUID.fromString(first.id))
        assertTrue(VpnProfile::class.java.declaredFields.none { it.name == "clientId" })
        assertEquals(first.server, second.server)
        assertEquals(first.token, second.token)
        assertFalse(first.autoConnect)
        assertFalse(second.autoConnect)
        assertEquals("Test", first.name)
        assertEquals("example-token", first.token)
    }

    @Test
    fun cancellationAndInvalidResultsDoNotCreateDrafts() {
        assertNull(qrProfileDraft(false, uri()))
        assertNull(qrProfileDraft(false, null))
        assertNull(qrProfileDraft(true, null))
        assertNull(qrProfileDraft(true, "https://example.com"))
    }

    @Test
    fun activeGatewayGossipInsertsBeforeInlineSeedAndDeduplicates() {
        val sources = listOf(
            "https://cdn.example.com/m.json",
            "inline:eyJzZXF1ZW5jZSI6MX0",
        )
        val updated = manifestSourcesWithActiveGatewayGossip(
            sources,
            "https://hk1.porta-edge.io:8443/",
        )
        assertEquals(
            listOf(
                "https://cdn.example.com/m.json",
                "https://hk1.porta-edge.io:8443/v1/manifest",
                "inline:eyJzZXF1ZW5jZSI6MX0",
            ),
            updated,
        )
        assertEquals(
            updated,
            manifestSourcesWithActiveGatewayGossip(updated, "https://HK1.porta-edge.io:8443"),
        )
        assertEquals(
            listOf(
                "https://cdn.example.com/m.json",
                "https://sg1.porta-edge.io/v1/manifest",
                "inline:eyJzZXF1ZW5jZSI6MX0",
            ),
            manifestSourcesWithActiveGatewayGossip(sources, "https://sg1.porta-edge.io:443/"),
        )
    }

    private fun uri(
        server: String = "https://vpn.example.com:8443",
        token: String = "example-token",
        name: String? = null,
    ): String = "porta://profile?v=1&server=${encode(server)}&token=${encode(token)}" +
        if (name == null) "" else "&name=${encode(name)}"

    private fun encode(value: String): String = URLEncoder.encode(value, "UTF-8")
}
