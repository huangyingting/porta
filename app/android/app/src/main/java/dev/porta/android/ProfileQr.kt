package dev.porta.android

import java.net.URI
import java.net.URISyntaxException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.UUID

internal class ProfileQr private constructor(
    val server: String,
    val token: String,
    val name: String,
    val backupServers: List<String> = emptyList(),
    val relay: String = "",
    val relays: List<String> = emptyList(),
    val manifestUrls: List<String> = emptyList(),
    val manifestKey: String? = null,
    val manifestSecret: String? = null,
    val dohUrls: List<String> = emptyList(),
    val transport: String = "auto",
    val wsPath: String = "",
    val tlsSni: String = "",
    val thumbprint: String = "",
    val allowLan: Boolean? = null,
    val bypassChina: Boolean = false,
    val excludeRoutes: List<String> = emptyList(),
    val excludeDomains: List<String> = emptyList(),
    val evasion: String = "",
    val tlsEch: String = "",
    val echConfig: String = "",
) {
    fun newProfile(): VpnProfile = VpnProfile(
        id = UUID.randomUUID().toString(),
        name = name,
        server = server,
        token = token,
        autoConnect = false,
        backupServers = backupServers,
        allowLan = allowLan ?: false,
        relay = relay,
        transport = transport,
        relays = relays,
        manifestUrls = manifestUrls,
        manifestKey = manifestKey.orEmpty(),
        manifestSecret = manifestSecret.orEmpty(),
        dohUrls = dohUrls,
        wsPath = wsPath,
        tlsSni = tlsSni,
        thumbprint = thumbprint,
        bypassChina = bypassChina,
        excludeRoutes = excludeRoutes,
        excludeDomains = excludeDomains,
        evasion = evasion,
        tlsEch = tlsEch,
        echConfig = echConfig,
    )

    companion object {
        const val MAX_RAW_LENGTH = 12288

        private val SINGLE_KEYS = setOf(
            "v", "server", "token", "name", "manifest_secret", "transport",
            "ws_path", "sni", "thumbprint", "allow_lan", "bypass_china", "browser",
            "evasion", "tls_fragment", "tls_sni_mode", "tls_padding", "quic_evasion",
            "tls_ech", "ech", "ech_config",
        )
        private val REPEATABLE_KEYS = setOf("backup", "manifest", "manifest_key", "doh", "relay", "exclude")

        fun parse(payload: String?): ProfileQr? {
            if (payload == null || payload.length !in 1..MAX_RAW_LENGTH || payload.any { it.code > 127 }) return null
            val uri = try {
                URI(payload)
            } catch (_: URISyntaxException) {
                return null
            }
            if (uri.scheme != "porta" || uri.rawAuthority != "profile" ||
                uri.rawPath != "" || uri.rawFragment != null
            ) return null
            val query = uri.rawQuery ?: return null
            val parameters = mutableMapOf<String, String>()
            val backups = mutableListOf<String>()
            val manifests = mutableListOf<String>()
            val manifestKeys = mutableListOf<String>()
            val dohs = mutableListOf<String>()
            val rawRelays = mutableListOf<String>()
            val rawExcludes = mutableListOf<String>()
            val rawExcludeDomains = mutableListOf<String>()
            for (part in query.split('&')) {
                val separator = part.indexOf('=')
                if (separator <= 0) return null
                val key = decodeForm(part.substring(0, separator)) ?: return null
                val value = decodeForm(part.substring(separator + 1)) ?: return null
                when (key) {
                    in SINGLE_KEYS -> {
                        if (key in parameters) return null
                        parameters[key] = value
                    }
                    "backup" -> backups += value
                    "manifest" -> manifests += value
                    "manifest_key" -> {
                        for (item in value.split(',')) {
                            val trimmed = item.trim()
                            if (trimmed.isEmpty()) return null
                            if (trimmed !in manifestKeys) manifestKeys += trimmed
                        }
                    }
                    "doh" -> dohs += value
                    "relay" -> rawRelays += value
                    "exclude" -> rawExcludes += value
                    "exclude_domain", "exclude_domains" -> {
                        for (item in value.split(',')) {
                            val trimmed = item.trim()
                            if (trimmed.isNotEmpty()) rawExcludeDomains += trimmed
                        }
                    }
                    else -> return null
                }
            }
            if (parameters["v"] != "1") return null
            val token = parameters["token"] ?: return null
            val name = parameters["name"].orEmpty()
            val manifestKey = manifestKeys.takeIf { it.isNotEmpty() }?.joinToString(",")
            val manifestSecret = parameters["manifest_secret"]
            if (manifests.isNotEmpty()) {
                if (manifestKeys.size !in 1..8 ||
                    manifestKeys.any { part ->
                        part.length !in 32..256 ||
                            !part.all { it in '0'..'9' || it in 'a'..'z' || it in 'A'..'Z' || it == '-' || it == '_' }
                    }
                ) return null
                if (manifests.any {
                        if (it.startsWith("inline:")) {
                            val payloadPart = it.removePrefix("inline:")
                            payloadPart.length < 16 || it.toByteArray(Charsets.UTF_8).size > 8192 ||
                                !payloadPart.all { c ->
                                    c in '0'..'9' || c in 'a'..'z' || c in 'A'..'Z' ||
                                        c == '-' || c == '_' || c == '+' || c == '/' || c == '='
                                }
                        } else {
                            it.isEmpty() || it.toByteArray(Charsets.UTF_8).size > 512 ||
                                !(it.startsWith("https://") || it.startsWith("dns:"))
                        }
                    }
                ) return null
                if (manifestSecret != null &&
                    (manifestSecret.isEmpty() || manifestSecret.length > 256 || !isValidToken(manifestSecret))
                ) return null
            } else if (manifestKey != null || manifestSecret != null) {
                return null
            }
            val server = if ("server" in parameters) {
                val explicitServer = parameters.getValue("server")
                if (explicitServer.toByteArray(Charsets.UTF_8).size > 512 || !isHttpsOrigin(explicitServer)) {
                    return null
                }
                explicitServer
            } else if (manifests.isNotEmpty()) {
                ""
            } else {
                return null
            }
            if (backups.size > 16 || backups.any { it.toByteArray(Charsets.UTF_8).size > 512 || !isHttpsOrigin(it) }) {
                return null
            }
            if (backups.isNotEmpty() && server.isEmpty() && manifests.isEmpty()) {
                return null
            }
            var singleRelay = ""
            val originRelays = mutableListOf<String>()
            if (rawRelays.size == 1 && !rawRelays[0].contains('=')) {
                val value = rawRelays[0]
                if (value.isEmpty() || value != value.trim() || !isRelayAddress(value) ||
                    backups.isNotEmpty() || server.isEmpty()
                ) {
                    return null
                }
                singleRelay = value
            } else if (rawRelays.isNotEmpty()) {
                if (rawRelays.size > 16 || rawRelays.any {
                        it.isEmpty() || it != it.trim() ||
                            it.toByteArray(Charsets.UTF_8).size > 512 || !isOriginRelayMapping(it)
                    }
                ) {
                    return null
                }
                originRelays += rawRelays.distinct()
            }
            if (dohs.any { it != "auto" && (it.toByteArray(Charsets.UTF_8).size > 512 || !it.startsWith("https://")) }) {
                return null
            }
            val transport = when (val raw = parameters["transport"]) {
                null, "auto" -> "auto"
                "prefer-h2", "prefer_h2" -> "prefer-h2"
                "h3", "h2", "ws" -> raw
                else -> return null
            }
            val wsPath = parameters["ws_path"]?.also { if (!isWsPath(it)) return null }.orEmpty()
            val tlsSni = if ("sni" in parameters) {
                normalizeTlsSni(parameters.getValue("sni")) ?: return null
            } else {
                ""
            }
            val thumbprint = if ("thumbprint" in parameters) {
                normalizeThumbprint(parameters.getValue("thumbprint")) ?: return null
            } else {
                ""
            }
            val allowLan = when (parameters["allow_lan"]) {
                null -> null
                "0", "false" -> false
                "1", "true" -> true
                else -> return null
            }
            if ("browser" in parameters) {
                when (parameters.getValue("browser").lowercase()) {
                    "auto", "chrome", "firefox", "safari", "edge" -> {}
                    else -> return null
                }
            }
            val bypassChina = when (parameters["bypass_china"]) {
                null, "0", "false" -> false
                "1", "true" -> true
                else -> return null
            }
            val basePreset = if ("evasion" in parameters) {
                val raw = parameters.getValue("evasion")
                normalizeProfileEvasionPreset(raw).takeIf { it.isNotEmpty() } ?: return null
            } else {
                ""
            }
            if ("tls_ech" in parameters && "ech" in parameters) return null
            val echConfig = if ("ech_config" in parameters) {
                normalizeEchConfig(parameters.getValue("ech_config")) ?: return null
            } else {
                ""
            }
            val rawTlsEch = parameters["tls_ech"] ?: parameters["ech"]
            val explicitTlsEch = if (rawTlsEch != null) {
                normalizeProfileTlsEch(rawTlsEch).takeIf { it.isNotEmpty() } ?: return null
            } else {
                ""
            }
            val hasFineGrainedEvasion =
                "tls_fragment" in parameters ||
                    "tls_sni_mode" in parameters ||
                    "tls_padding" in parameters ||
                    "quic_evasion" in parameters
            val evasion = if (hasFineGrainedEvasion) {
                resolveFineGrainedEvasion(
                    basePreset = basePreset,
                    rawTlsFragment = parameters["tls_fragment"],
                    rawTlsSniMode = parameters["tls_sni_mode"],
                    rawTlsPadding = parameters["tls_padding"],
                    rawQuicEvasion = parameters["quic_evasion"],
                    explicitTlsEch = explicitTlsEch,
                    hasEchConfig = echConfig.isNotEmpty(),
                ) ?: return null
            } else {
                basePreset
            }
            val tlsEch = if (explicitTlsEch.isNotEmpty()) {
                explicitTlsEch
            } else if (evasion == "off") {
                "off"
            } else if (echConfig.isNotEmpty()) {
                "auto"
            } else {
                ""
            }
            if (rawExcludes.size > 64 || rawExcludes.any { !isExcludedPrefix(it) }) return null
            val excludeRoutes = rawExcludes.distinct()
            val normalizedExcludeDomains = rawExcludeDomains.map { normalizeExcludeDomain(it) ?: return null }.distinct()
            if (normalizedExcludeDomains.size > 64) return null
            if (token.length !in 1..512 || !isValidToken(token) || token != token.trim()) return null
            if (name.toByteArray(Charsets.UTF_8).size > 80 || name != name.trim() ||
                name.any { Character.isISOControl(it) }
            ) return null
            val resolvedName = name.ifEmpty {
                if (server.isNotEmpty()) {
                    profileName(server)
                } else {
                    manifestDefaultName(manifests)
                }
            }
            return ProfileQr(
                server = server,
                token = token,
                name = resolvedName,
                backupServers = backups,
                relay = singleRelay,
                relays = originRelays,
                manifestUrls = manifests,
                manifestKey = manifestKey,
                manifestSecret = manifestSecret,
                dohUrls = dohs,
                transport = transport,
                wsPath = wsPath,
                tlsSni = tlsSni,
                thumbprint = thumbprint,
                allowLan = allowLan,
                bypassChina = bypassChina,
                excludeRoutes = excludeRoutes,
                excludeDomains = normalizedExcludeDomains,
                evasion = evasion,
                tlsEch = tlsEch,
                echConfig = echConfig,
            )
        }

        private fun manifestDefaultName(sources: List<String>): String {
            val primary = sources.firstOrNull { !it.startsWith("inline:") } ?: return "Porta"
            return if (primary.startsWith("dns:")) {
                primary.removePrefix("dns:").removePrefix("_porta.").ifBlank { "VPN server" }
            } else {
                profileName(primary)
            }
        }

        private fun decodeForm(value: String): String? {
            val bytes = ByteArray(value.length)
            var size = 0
            var index = 0
            while (index < value.length) {
                when (val character = value[index++]) {
                    '+' -> bytes[size++] = ' '.code.toByte()
                    '%' -> {
                        if (index + 1 >= value.length) return null
                        val high = value[index++].digitToIntOrNull(16) ?: return null
                        val low = value[index++].digitToIntOrNull(16) ?: return null
                        bytes[size++] = ((high shl 4) or low).toByte()
                    }
                    else -> bytes[size++] = character.code.toByte()
                }
            }
            return try {
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes, 0, size)).toString()
            } catch (_: CharacterCodingException) {
                null
            }
        }
    }
}

internal fun qrProfileDraft(resultAccepted: Boolean, payload: String?): VpnProfile? =
    if (resultAccepted) ProfileQr.parse(payload)?.newProfile() else null
