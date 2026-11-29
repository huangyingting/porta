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
    val manifestUrls: List<String> = emptyList(),
    val manifestKey: String? = null,
    val manifestSecret: String? = null,
    val dohUrls: List<String> = emptyList(),
    val transport: String = "auto",
) {
    fun newProfile(): VpnProfile = VpnProfile(
        id = UUID.randomUUID().toString(),
        name = name,
        server = server,
        token = token,
        autoConnect = false,
        backupServers = backupServers,
        relay = relay,
        transport = transport,
    )

    companion object {
        const val MAX_RAW_LENGTH = 4096

        private val SINGLE_KEYS = setOf(
            "v", "server", "token", "name", "relay", "manifest_key", "manifest_secret", "transport",
        )
        private val REPEATABLE_KEYS = setOf("backup", "manifest", "doh")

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
            val dohs = mutableListOf<String>()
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
                    "doh" -> dohs += value
                    else -> return null
                }
            }
            if (parameters["v"] != "1") return null
            val server = parameters["server"] ?: return null
            val token = parameters["token"] ?: return null
            val name = parameters["name"].orEmpty()
            if (server.toByteArray(Charsets.UTF_8).size > 512 || !isHttpsOrigin(server)) return null
            if (backups.size > 7 || backups.any { it.toByteArray(Charsets.UTF_8).size > 512 || !isHttpsOrigin(it) }) {
                return null
            }
            val relay = parameters["relay"]?.let { value ->
                if (value.isEmpty() || value != value.trim() || !isRelayAddress(value) || backups.isNotEmpty()) {
                    return null
                }
                value
            }.orEmpty()
            val manifestKey = parameters["manifest_key"]
            val manifestSecret = parameters["manifest_secret"]
            if (manifests.isNotEmpty()) {
                if (manifestKey == null || manifestKey.length !in 32..256 ||
                    !manifestKey.all { it in '0'..'9' || it in 'a'..'z' || it in 'A'..'Z' || it == '-' || it == '_' }
                ) return null
                if (manifests.any {
                        it.isEmpty() || it.toByteArray(Charsets.UTF_8).size > 512 ||
                            !(it.startsWith("https://") || it.startsWith("dns:"))
                    }
                ) return null
                if (manifestSecret != null &&
                    (manifestSecret.isEmpty() || manifestSecret.length > 256 || !isValidToken(manifestSecret))
                ) return null
            } else if (manifestKey != null || manifestSecret != null) {
                return null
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
            if (token.length !in 1..512 || !isValidToken(token) || token != token.trim()) return null
            if (name.toByteArray(Charsets.UTF_8).size > 80 || name != name.trim() ||
                name.any { Character.isISOControl(it) }
            ) return null
            return ProfileQr(
                server = server,
                token = token,
                name = name.ifEmpty { profileName(server) },
                backupServers = backups,
                relay = relay,
                manifestUrls = manifests,
                manifestKey = manifestKey,
                manifestSecret = manifestSecret,
                dohUrls = dohs,
                transport = transport,
            )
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
