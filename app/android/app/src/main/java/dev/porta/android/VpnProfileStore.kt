package dev.porta.android

import android.annotation.SuppressLint
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal data class VpnProfile(
    val id: String,
    val name: String,
    val server: String,
    val token: String,
    val autoConnect: Boolean,
    /** Further gateways sharing the account; the fastest one is used. */
    val backupServers: List<String> = emptyList(),
    /** In a full tunnel, keep the local network reachable outside it. */
    val allowLan: Boolean = false,
    /** Which apps the tunnel carries. */
    val appMode: AppMode = AppMode.ALL,
    /** Package names for [AppMode.ONLY] and [AppMode.EXCEPT]. */
    val apps: List<String> = emptyList(),
    /** `IP[:PORT]` of a relay that forwards to the gateway, or empty. */
    val relay: String = "",
    /** `auto`, `prefer-h2`, `h3`, `h2` or `ws`. */
    val transport: String = "auto",
    /** Per-gateway `https://origin=IP[:PORT]` relay mappings. */
    val relays: List<String> = emptyList(),
    /** Signed/encrypted manifest URLs (`https://...` or `dns:...`). */
    val manifestUrls: List<String> = emptyList(),
    /** Base64/SPKI Ed25519 verifying key for [manifestUrls]. */
    val manifestKey: String = "",
    /** Optional pre-shared secret for encrypted manifests (`enc:v1:...`). */
    val manifestSecret: String = "",
    /** Encrypted DoH resolver URLs or `auto`. */
    val dohUrls: List<String> = emptyList(),
    /** Optional custom HTTP/1.1 WebSocket tunnel upgrade path (defaults to `/v1/ws`). */
    val wsPath: String = "",
    /** Optional TLS ClientHello SNI override for domain fronting / IP-literal cloaking. */
    val tlsSni: String = "",
    /** Optional 64-hex SHA-256 leaf certificate pin for self-signed / raw-IP gateways. */
    val thumbprint: String = "",
    /** Bypass Mainland China domestic IPv4/IPv6 supernets outside a full tunnel. */
    val bypassChina: Boolean = false,
    /** Explicit IPv4/IPv6 CIDRs bypassed outside a full tunnel. */
    val excludeRoutes: List<String> = emptyList(),
    /** Explicit DNS domains resolved and bypassed outside a full tunnel. */
    val excludeDomains: List<String> = emptyList(),
    /** Optional DPI evasion preset (`off`, `auto`, `aggressive`, or empty for default). */
    val evasion: String = "",
    /** Optional TLS ECH mode (`off`, `auto`, `require`, or empty for default). */
    val tlsEch: String = "",
    /** Optional base64-encoded RFC 9849 ECHConfigList. */
    val echConfig: String = "",
)

internal fun VpnProfile.hasEndpointOrManifest(): Boolean =
    isHttpsOrigin(server) || (manifestUrls.isNotEmpty() && manifestKey.isNotBlank())

internal fun VpnProfile.displayServerLabel(): String = when {
    server.isNotBlank() -> server.removePrefix("https://")
    manifestUrls.any { !it.startsWith("inline:") } ->
        manifestUrls.first { !it.startsWith("inline:") }.removePrefix("https://").removePrefix("dns:")
    manifestUrls.isNotEmpty() -> "Porta Fleet"
    else -> "Porta"
}

internal class VpnProfileStore(private val context: Context) {
    private val preferences = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
    private val repository = ProfileRepository(
        object : ProfileStorage {
            override fun read(): ProfileStorageState {
                val archives = preferences.all.filterKeys { it.startsWith(KEY_ARCHIVE_PREFIX) }
                    .values.mapNotNull { value ->
                        try {
                            val archive = JSONObject(value as? String ?: return@mapNotNull null)
                            ProfileSnapshot(
                                archive.getString(KEY_PROFILES),
                                archive.getString(KEY_KEY_ALIAS),
                                archive.optString(KEY_SELECTED_PROFILE).takeIf { it.isNotEmpty() },
                            )
                        } catch (error: JSONException) {
                            // A damaged archive must not hide healthy active profiles.
                            // Leave its original preference untouched for later recovery.
                            Log.e(TAG, "Could not read a profile recovery archive", error)
                            null
                        }
                    }
                return ProfileStorageState(
                    ProfileSnapshot(
                        preferences.getString(KEY_PROFILES, null),
                        preferences.getString(KEY_KEY_ALIAS, null) ?: KEY_ALIAS,
                        preferences.getString(KEY_SELECTED_PROFILE, null),
                    ),
                    archives,
                )
            }

            @SuppressLint("ApplySharedPref")
            override fun commit(state: ProfileStorageState): Boolean {
                val editor = preferences.edit()
                state.archives.forEach { archive ->
                    val encoded = JSONObject()
                        .put(KEY_PROFILES, archive.encoded)
                        .put(KEY_KEY_ALIAS, archive.keyAlias)
                        .put(KEY_SELECTED_PROFILE, archive.selectedProfileId).toString()
                    val id = MessageDigest.getInstance("SHA-256").digest(encoded.toByteArray(Charsets.UTF_8))
                        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    editor.putString(KEY_ARCHIVE_PREFIX + id, encoded)
                }
                return editor
                    .putString(KEY_PROFILES, state.current.encoded)
                    .putString(KEY_KEY_ALIAS, state.current.keyAlias)
                    .putString(KEY_SELECTED_PROFILE, state.current.selectedProfileId)
                    .commit()
            }
        },
        object : ProfileCodec {
            override fun decode(snapshot: ProfileSnapshot): ProfileReadResult = readProfiles(snapshot)

            override fun encode(profiles: List<VpnProfile>, keyAlias: String): String {
                val entries = JSONArray()
                profiles.forEach { entries.put(this@VpnProfileStore.encode(it, keyAlias)) }
                return entries.toString()
            }
        },
    )

    fun read(): Pair<ProfileSnapshot, ProfileReadResult> {
        val rawEncoded = preferences.getString(KEY_PROFILES, null)
        val rawAlias = preferences.getString(KEY_KEY_ALIAS, null) ?: KEY_ALIAS
        val rawSelected = preferences.getString(KEY_SELECTED_PROFILE, null)
        synchronized(CACHE_LOCK) {
            val hit = cachedRead
            if (hit != null &&
                hit.encoded == rawEncoded &&
                hit.keyAlias == rawAlias &&
                hit.selectedProfileId == rawSelected
            ) {
                return hit.value
            }
        }
        val fresh = repository.read()
        // Only cache clean reads, keyed strictly on the decoded snapshot itself
        // to avoid TOCTOU key/value mismatch across concurrent writes.
        if (!fresh.second.needsRecovery) {
            synchronized(CACHE_LOCK) {
                cachedRead = CachedProfileRead(
                    encoded = fresh.first.encoded,
                    keyAlias = fresh.first.keyAlias,
                    selectedProfileId = fresh.first.selectedProfileId,
                    value = fresh,
                )
            }
        }
        return fresh
    }

    fun profiles(): List<VpnProfile> = read().second.profiles

    private fun readProfiles(snapshot: ProfileSnapshot): ProfileReadResult {
        val encoded = snapshot.encoded ?: return ProfileReadResult(emptyList())
        return try {
            val entries = JSONArray(encoded)
            val profiles = mutableListOf<VpnProfile>()
            var unreadable = 0
            for (index in 0 until entries.length()) {
                val entry = entries.optJSONObject(index)
                val profile = entry?.let { decode(it, snapshot.keyAlias) }
                if (profile == null) unreadable++ else profiles += profile
            }
            ProfileReadResult(profiles, unreadableEntries = unreadable)
        } catch (error: JSONException) {
            Log.e(TAG, "Could not read VPN profiles", error)
            ProfileReadResult(emptyList(), unreadableDocument = true)
        }
    }

    fun save(profile: VpnProfile): Boolean = write { repository.save(profile) }
    fun delete(profileId: String): Boolean = write { repository.delete(profileId) }
    fun recover(expected: ProfileSnapshot): Boolean = write { repository.recover(expected) }
    fun archiveCount(): Int = repository.archiveCount()
    fun restoreArchives(): Int {
        var count = -1
        write { count = repository.restoreArchives(); count >= 0 }
        return count
    }
    fun selectedProfileId(): String? = repository.selectedProfileId()
    fun select(profileId: String?) { write { repository.select(profileId) } }
    fun lastActiveProfileId(): String? =
        preferences.getString(KEY_LAST_ACTIVE_PROFILE, null)?.takeIf { it.isNotEmpty() }
    fun setLastActiveProfileId(profileId: String?) {
        val editor = preferences.edit()
        if (profileId.isNullOrBlank()) {
            editor.remove(KEY_LAST_ACTIVE_PROFILE)
        } else {
            editor.putString(KEY_LAST_ACTIVE_PROFILE, profileId)
        }
        editor.apply()
    }

    private fun write(action: () -> Boolean): Boolean {
        return try {
            action()
        } catch (error: GeneralSecurityException) {
            Log.e(TAG, "Could not encrypt VPN profiles", error)
            false
        } catch (error: IOException) {
            Log.e(TAG, "Could not encrypt VPN profiles", error)
            false
        } finally {
            synchronized(CACHE_LOCK) { cachedRead = null }
        }
    }

    private fun encode(profile: VpnProfile, keyAlias: String): JSONObject {
        val secretKey = encryptionKey(keyAlias, create = true)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        cipher.updateAAD(ProfileTokenFormat.associatedData(profile.id, profile.server))
        val encrypted = cipher.doFinal(profile.token.toByteArray(Charsets.UTF_8))
        val encoded = JSONObject()
            .put(KEY_VERSION, ProfileTokenFormat.VERSION)
            .put(KEY_ID, profile.id)
            .put(KEY_NAME, profile.name)
            .put(KEY_SERVER, profile.server)
            .put(KEY_AUTO_CONNECT, profile.autoConnect)
            .put(KEY_BACKUP_SERVERS, org.json.JSONArray(profile.backupServers))
            .put(KEY_ALLOW_LAN, profile.allowLan)
            .put(KEY_APP_MODE, profile.appMode.code)
            .put(KEY_APPS, org.json.JSONArray(profile.apps))
            .put(KEY_RELAY, profile.relay)
            .put(KEY_TRANSPORT, profile.transport)
            .put(KEY_RELAYS, org.json.JSONArray(profile.relays))
            .put(KEY_MANIFEST_URLS, org.json.JSONArray(profile.manifestUrls))
            .put(KEY_MANIFEST_KEY, profile.manifestKey)
            .put(KEY_DOH_URLS, org.json.JSONArray(profile.dohUrls))
            .put(KEY_WS_PATH, profile.wsPath)
            .put(KEY_TLS_SNI, profile.tlsSni)
            .put(KEY_THUMBPRINT, profile.thumbprint)
            .put(KEY_BYPASS_CHINA, profile.bypassChina)
            .put(KEY_EXCLUDE_ROUTES, org.json.JSONArray(profile.excludeRoutes))
            .put(KEY_EXCLUDE_DOMAINS, org.json.JSONArray(profile.excludeDomains))
            .put(KEY_EVASION, profile.evasion)
            .put(KEY_TLS_ECH, profile.tlsEch)
            .put(KEY_ECH_CONFIG, profile.echConfig)
            .put(KEY_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .put(KEY_TOKEN, Base64.encodeToString(encrypted, Base64.NO_WRAP))
        if (profile.manifestSecret.isNotEmpty()) {
            val secretCipher = Cipher.getInstance(TRANSFORMATION)
            secretCipher.init(Cipher.ENCRYPT_MODE, secretKey)
            secretCipher.updateAAD(
                ProfileTokenFormat.associatedData(profile.id, "${profile.server}#manifestSecret"),
            )
            val encryptedSecret = secretCipher.doFinal(profile.manifestSecret.toByteArray(Charsets.UTF_8))
            encoded.put(KEY_MANIFEST_SECRET_IV, Base64.encodeToString(secretCipher.iv, Base64.NO_WRAP))
            encoded.put(KEY_MANIFEST_SECRET, Base64.encodeToString(encryptedSecret, Base64.NO_WRAP))
        }
        return encoded
    }

    private fun decode(entry: JSONObject, keyAlias: String): VpnProfile? {
        return try {
            if (entry.getInt(KEY_VERSION) != ProfileTokenFormat.VERSION) {
                throw JSONException("Unsupported profile storage version")
            }
            val profile = VpnProfile(
                id = entry.getString(KEY_ID),
                name = entry.getString(KEY_NAME),
                server = entry.getString(KEY_SERVER),
                token = "",
                autoConnect = entry.optBoolean(KEY_AUTO_CONNECT),
                backupServers = entry.optJSONArray(KEY_BACKUP_SERVERS)?.let { array ->
                    (0 until array.length()).map { array.getString(it) }.filter(::isHttpsOrigin)
                }.orEmpty(),
                allowLan = entry.optBoolean(KEY_ALLOW_LAN),
                appMode = AppMode.fromCode(entry.optString(KEY_APP_MODE)),
                apps = entry.optJSONArray(KEY_APPS)?.let { array ->
                    (0 until array.length()).map { array.getString(it) }.filter(::isPackageName)
                }.orEmpty().take(MAX_PROFILE_APPS),
                relay = entry.optString(KEY_RELAY).takeIf(::isRelayAddress)?.trim().orEmpty(),
                transport = normalizeProfileTransport(entry.optString(KEY_TRANSPORT)),
                relays = entry.optJSONArray(KEY_RELAYS)?.let { array ->
                    (0 until array.length()).map { array.getString(it) }.filter(::isOriginRelayMapping)
                }.orEmpty().take(16),
                manifestUrls = entry.optJSONArray(KEY_MANIFEST_URLS)?.let { array ->
                    (0 until array.length()).map { array.getString(it).trim() }
                        .filter {
                            it.startsWith("https://") || it.startsWith("dns:") || it.startsWith("inline:")
                        }
                }.orEmpty().take(16),
                manifestKey = entry.optString(KEY_MANIFEST_KEY).trim(),
                dohUrls = entry.optJSONArray(KEY_DOH_URLS)?.let { array ->
                    (0 until array.length()).map { array.getString(it).trim() }
                        .filter { it == "auto" || it.startsWith("https://") }
                }.orEmpty().take(8),
                wsPath = entry.optString(KEY_WS_PATH).trim().takeIf(::isWsPath).orEmpty(),
                tlsSni = normalizeTlsSni(entry.optString(KEY_TLS_SNI).trim()).orEmpty(),
                thumbprint = normalizeThumbprint(entry.optString(KEY_THUMBPRINT).trim()).orEmpty(),
                bypassChina = entry.optBoolean(KEY_BYPASS_CHINA, false),
                excludeRoutes = entry.optJSONArray(KEY_EXCLUDE_ROUTES)?.let { array ->
                    (0 until array.length()).map { array.getString(it).trim() }
                        .filter(::isExcludedPrefix)
                }.orEmpty().take(64),
                excludeDomains = entry.optJSONArray(KEY_EXCLUDE_DOMAINS)?.let { array ->
                    (0 until array.length()).mapNotNull { normalizeExcludeDomain(array.getString(it)) }
                }.orEmpty().distinct().take(64),
                evasion = normalizeProfileEvasion(entry.optString(KEY_EVASION)),
                tlsEch = normalizeProfileTlsEch(entry.optString(KEY_TLS_ECH)),
                echConfig = normalizeEchConfig(entry.optString(KEY_ECH_CONFIG).trim()).orEmpty(),
            )
            val secretKey = encryptionKey(keyAlias, create = false)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                secretKey,
                GCMParameterSpec(128, Base64.decode(entry.getString(KEY_IV), Base64.NO_WRAP)),
            )
            cipher.updateAAD(ProfileTokenFormat.associatedData(profile.id, profile.server))
            val hasManifestSecret = entry.has(KEY_MANIFEST_SECRET)
            val hasManifestSecretIv = entry.has(KEY_MANIFEST_SECRET_IV)
            if (hasManifestSecret != hasManifestSecretIv) {
                Log.e(TAG, "Profile has mismatched manifest secret ciphertext/IV fields")
                return null
            }
            val decryptedManifestSecret = if (hasManifestSecret) {
                val secretCipher = Cipher.getInstance(TRANSFORMATION)
                secretCipher.init(
                    Cipher.DECRYPT_MODE,
                    secretKey,
                    GCMParameterSpec(128, Base64.decode(entry.getString(KEY_MANIFEST_SECRET_IV), Base64.NO_WRAP)),
                )
                secretCipher.updateAAD(
                    ProfileTokenFormat.associatedData(profile.id, "${profile.server}#manifestSecret"),
                )
                secretCipher.doFinal(Base64.decode(entry.getString(KEY_MANIFEST_SECRET), Base64.NO_WRAP))
                    .toString(Charsets.UTF_8)
            } else {
                ""
            }
            profile.copy(
                token = cipher.doFinal(Base64.decode(entry.getString(KEY_TOKEN), Base64.NO_WRAP))
                    .toString(Charsets.UTF_8),
                manifestSecret = decryptedManifestSecret,
            )
        } catch (error: GeneralSecurityException) {
            Log.e(TAG, "Could not decrypt a VPN profile", error)
            null
        } catch (error: IOException) {
            Log.e(TAG, "Could not decrypt a VPN profile", error)
            null
        } catch (error: JSONException) {
            Log.e(TAG, "Could not decrypt a VPN profile", error)
            null
        } catch (error: IllegalArgumentException) {
            Log.e(TAG, "Could not decrypt a VPN profile", error)
            null
        }
    }

    private fun encryptionKey(keyAlias: String, create: Boolean): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (keyStore.getKey(keyAlias, null) as? SecretKey)?.let { return it }
        if (!create || keyStore.containsAlias(keyAlias)) {
            throw KeyStoreException("The saved profile encryption key is unavailable")
        }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
            init(
                KeyGenParameterSpec.Builder(
                    keyAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build(),
            )
            generateKey()
        }
    }

    private data class CachedProfileRead(
        val encoded: String?,
        val keyAlias: String,
        val selectedProfileId: String?,
        val value: Pair<ProfileSnapshot, ProfileReadResult>,
    )

    companion object {
        private val CACHE_LOCK = Any()
        @Volatile private var cachedRead: CachedProfileRead? = null
        private const val TAG = "VpnProfileStore"
        private const val PREFERENCES = "vpn_profiles"
        private const val KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "porta-profile-token-v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_PROFILES = "profiles"
        private const val KEY_SELECTED_PROFILE = "selected_profile"
        private const val KEY_LAST_ACTIVE_PROFILE = "last_active_profile"
        private const val KEY_KEY_ALIAS = "key_alias"
        private const val KEY_ARCHIVE_PREFIX = "recovery_archive:"
        private const val KEY_ID = "id"
        private const val KEY_NAME = "name"
        private const val KEY_SERVER = "server"
        private const val KEY_BACKUP_SERVERS = "backupServers"
        private const val KEY_ALLOW_LAN = "allowLan"
        private const val KEY_APP_MODE = "appMode"
        private const val KEY_APPS = "apps"
        private const val KEY_RELAY = "relay"
        private const val KEY_RELAYS = "relays"
        private const val KEY_MANIFEST_URLS = "manifestUrls"
        private const val KEY_MANIFEST_KEY = "manifestKey"
        private const val KEY_MANIFEST_SECRET = "manifestSecret"
        private const val KEY_MANIFEST_SECRET_IV = "manifestSecretIv"
        private const val KEY_DOH_URLS = "dohUrls"
        private const val KEY_WS_PATH = "wsPath"
        private const val KEY_TLS_SNI = "tlsSni"
        private const val KEY_THUMBPRINT = "thumbprint"
        private const val KEY_BYPASS_CHINA = "bypassChina"
        private const val KEY_EXCLUDE_ROUTES = "excludeRoutes"
        private const val KEY_EXCLUDE_DOMAINS = "excludeDomains"
        private const val KEY_EVASION = "evasion"
        private const val KEY_TLS_ECH = "tlsEch"
        private const val KEY_ECH_CONFIG = "echConfig"
        private const val KEY_TRANSPORT = "transport"
        private const val KEY_VERSION = "version"
        private const val KEY_AUTO_CONNECT = "auto_connect"
        private const val KEY_IV = "iv"
        private const val KEY_TOKEN = "token"
    }
}

internal fun normalizeProfileTransport(value: String?): String = when (value?.trim()) {
    "prefer-h2", "prefer_h2" -> "prefer-h2"
    "h3" -> "h3"
    "h2" -> "h2"
    "ws" -> "ws"
    else -> "auto"
}

internal fun normalizeExcludeDomain(value: String?): String? {
    var trimmed = value?.trim()?.lowercase().orEmpty()
    if (trimmed.startsWith("*.")) trimmed = trimmed.removePrefix("*.")
    trimmed = trimmed.trimStart('.').trimEnd('.')
    if (trimmed.isEmpty() || trimmed.length > 253) return null
    if (trimmed.all { it in '0'..'9' || it == '.' } || trimmed.contains(':')) return null
    val labels = trimmed.split('.')
    if (labels.size < 2) return null
    for (label in labels) {
        if (label.isEmpty() || label.length > 63) return null
        if (label.first() == '-' || label.last() == '-') return null
        if (!label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }) return null
    }
    return trimmed
}

internal fun normalizeProfileEvasionPreset(value: String?): String = when (value?.trim()?.lowercase()) {
    "off" -> "off"
    "auto" -> "auto"
    "aggressive" -> "aggressive"
    else -> ""
}

internal fun normalizeProfileTlsFragment(value: String?): String? = when (value?.trim()?.lowercase()) {
    "", "off", "none" -> "off"
    "auto", "adaptive" -> "auto"
    "sni" -> "sni"
    "header", "hdr" -> "header"
    "version_split", "version-split", "version" -> "version_split"
    else -> null
}

internal fun normalizeProfileTlsSniMode(value: String?): String? = when (value?.trim()?.lowercase()) {
    "", "normal", "default" -> "normal"
    "omit", "none", "strip" -> "omit"
    "trailing_dot", "trailing-dot", "dot" -> "trailing_dot"
    "hex_punycode", "hex-punycode", "punycode" -> "hex_punycode"
    else -> null
}

internal fun normalizeProfileQuicEvasion(value: String?): String? = when (value?.trim()?.lowercase()) {
    "", "off", "none" -> "off"
    "auto", "adaptive" -> "auto"
    "decoy_crypto", "decoy-crypto", "decoy" -> "decoy_crypto"
    "ack_prefix", "ack-prefix", "ack" -> "ack_prefix"
    "decoy_and_ack", "decoy-and-ack", "both" -> "decoy_and_ack"
    else -> null
}

internal fun resolveFineGrainedEvasion(
    basePreset: String,
    rawTlsFragment: String?,
    rawTlsSniMode: String?,
    rawTlsPadding: String?,
    rawQuicEvasion: String?,
    explicitTlsEch: String,
    hasEchConfig: Boolean,
): String? {
    var tlsFragment = when (basePreset) {
        "auto" -> "auto"
        "aggressive" -> "header"
        else -> "off"
    }
    var tlsSniMode = if (basePreset == "aggressive") "trailing_dot" else "normal"
    var tlsPadding = 0
    var quicEvasion = when (basePreset) {
        "auto" -> "auto"
        "aggressive" -> "decoy_crypto"
        else -> "off"
    }
    var tlsEch = when {
        explicitTlsEch.isNotEmpty() -> explicitTlsEch
        basePreset == "auto" || basePreset == "aggressive" -> "auto"
        hasEchConfig && basePreset != "off" -> "auto"
        else -> "off"
    }
    if (rawTlsFragment != null) {
        tlsFragment = normalizeProfileTlsFragment(rawTlsFragment) ?: return null
    }
    if (rawTlsSniMode != null) {
        tlsSniMode = normalizeProfileTlsSniMode(rawTlsSniMode) ?: return null
    }
    if (rawTlsPadding != null) {
        val parsed = rawTlsPadding.trim().toIntOrNull() ?: return null
        if (parsed !in 0..4096) return null
        tlsPadding = parsed
    }
    if (rawQuicEvasion != null) {
        quicEvasion = normalizeProfileQuicEvasion(rawQuicEvasion) ?: return null
    }
    if (tlsFragment == "auto" && tlsSniMode == "normal" && tlsPadding == 0 && quicEvasion == "auto") {
        return "auto"
    }
    if (tlsFragment == "header" && tlsSniMode == "trailing_dot" && tlsPadding == 0 && quicEvasion == "decoy_crypto") {
        return "aggressive"
    }
    if (tlsFragment == "off" && tlsSniMode == "normal" && tlsPadding == 0 && quicEvasion == "off") {
        return if (basePreset == "off") "off" else ""
    }
    return formatCanonicalEvasionJson(tlsFragment, tlsSniMode, tlsPadding, quicEvasion, tlsEch)
}

private val EVASION_JSON_PAIR_REGEX =
    Regex("""^\s*"([a-z_]+)"\s*:\s*(?:"([A-Za-z0-9_-]*)"|([0-9]+))\s*$""")

private fun formatCanonicalEvasionJson(
    tlsFragment: String,
    tlsSniMode: String,
    tlsPadding: Int,
    quicEvasion: String,
    tlsEch: String,
): String =
    "{\"tls_fragment\":\"$tlsFragment\",\"tls_sni_mode\":\"$tlsSniMode\",\"tls_padding\":$tlsPadding,\"quic_evasion\":\"$quicEvasion\",\"tls_ech\":\"$tlsEch\"}"

internal fun normalizeProfileEvasion(value: String?): String {
    val trimmed = value?.trim().orEmpty()
    val preset = normalizeProfileEvasionPreset(trimmed)
    if (preset.isNotEmpty()) return preset
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
        val inner = trimmed.substring(1, trimmed.length - 1).trim()
        val fields = mutableMapOf<String, String>()
        if (inner.isNotEmpty()) {
            for (part in inner.split(',')) {
                val match = EVASION_JSON_PAIR_REGEX.matchEntire(part) ?: return ""
                val key = match.groupValues[1]
                if (key in fields) return ""
                fields[key] = match.groups[2]?.value ?: match.groupValues[3]
            }
        }
        val allowedKeys = setOf("tls_fragment", "tls_sni_mode", "tls_padding", "quic_evasion", "tls_ech")
        if (!allowedKeys.containsAll(fields.keys)) return ""
        val frag = normalizeProfileTlsFragment(fields["tls_fragment"] ?: "off") ?: return ""
        val sni = normalizeProfileTlsSniMode(fields["tls_sni_mode"] ?: "normal") ?: return ""
        val pad = (fields["tls_padding"] ?: "0").toIntOrNull() ?: return ""
        if (pad !in 0..4096) return ""
        val quic = normalizeProfileQuicEvasion(fields["quic_evasion"] ?: "off") ?: return ""
        val echRaw = fields["tls_ech"] ?: "off"
        val ech = if (echRaw.isEmpty()) "off" else normalizeProfileTlsEch(echRaw).ifEmpty { return "" }
        return formatCanonicalEvasionJson(frag, sni, pad, quic, ech)
    }
    return ""
}

internal fun normalizeProfileTlsEch(value: String?): String = when (value?.trim()?.lowercase()) {
    "off" -> "off"
    "auto" -> "auto"
    "require" -> "require"
    else -> ""
}

internal fun normalizeEchConfig(value: String): String? {
    if (value.isEmpty() || value != value.trim() || value.length > 4096) return null
    val decoded = try {
        if (value.contains('-') || value.contains('_')) {
            java.util.Base64.getUrlDecoder().decode(value)
        } else {
            java.util.Base64.getDecoder().decode(value)
        }
    } catch (_: IllegalArgumentException) {
        return null
    }
    if (decoded.size < 6 || decoded.size > 4096) return null
    val declared = ((decoded[0].toInt() and 0xff) shl 8) or (decoded[1].toInt() and 0xff)
    if (declared < 4 || declared + 2 != decoded.size) return null
    return value
}

internal fun profileName(server: String): String = try {
    java.net.URI(server).host?.removePrefix("www.")?.takeIf { it.isNotBlank() } ?: "VPN server"
} catch (_: Exception) {
    "VPN server"
}

internal fun isHttpsOrigin(server: String): Boolean = try {
    val uri = java.net.URI(server)
    uri.scheme == "https" && !uri.host.isNullOrBlank() && uri.userInfo == null &&
        uri.rawAuthority?.endsWith(":") != true &&
        (uri.port == -1 || uri.port in 1..65_535) &&
        (uri.path.isNullOrEmpty() || uri.path == "/") && uri.query == null && uri.fragment == null
} catch (_: java.net.URISyntaxException) {
    false
}

internal fun isValidToken(token: String): Boolean =
    token.isNotBlank() && token.all { it in ' '..'~' }

internal fun isWsPath(value: String): Boolean {
    if (value.toByteArray(Charsets.UTF_8).size !in 2..128 || value != value.trim() || !value.startsWith('/')) {
        return false
    }
    for (segment in value.substring(1).split('/')) {
        if (segment.isEmpty() || segment == "." || segment == "..") return false
        if (!segment.all {
                it in '0'..'9' || it in 'a'..'z' || it in 'A'..'Z' ||
                    it == '-' || it == '_' || it == '.' || it == '~'
            }
        ) {
            return false
        }
    }
    return true
}

internal fun normalizeTlsSni(value: String): String? {
    if (value.isEmpty() || value != value.trim()) return null
    val clean = value.removeSuffix(".").lowercase()
    if (clean.toByteArray(Charsets.UTF_8).size !in 1..253) return null
    if (parseIPv4Address(clean) != null || parseIPv6Address(clean) != null) return null
    val labels = clean.split('.')
    if (labels.isEmpty()) return null
    for (label in labels) {
        if (label.length !in 1..63 || label.startsWith('-') || label.endsWith('-')) return null
        if (!label.all { it in '0'..'9' || it in 'a'..'z' || it == '-' }) return null
    }
    return clean
}

internal fun normalizeThumbprint(value: String): String? {
    if (value.isEmpty() || value != value.trim()) return null
    val stripped = if (value.startsWith("sha256:", ignoreCase = true)) {
        value.substring(7)
    } else {
        value
    }
    val out = StringBuilder(64)
    for (ch in stripped) {
        if (ch == ':') continue
        when (ch) {
            in '0'..'9', in 'a'..'f' -> out.append(ch)
            in 'A'..'F' -> out.append(ch.lowercaseChar())
            else -> return null
        }
        if (out.length > 64) return null
    }
    return if (out.length == 64) out.toString() else null
}

internal fun isExcludedPrefix(value: String): Boolean {
    if (value.isEmpty() || value.length > 64 || value != value.trim()) return false
    val parts = value.split('/')
    if (parts.size != 2) return false
    val v4 = parseIPv4Address(parts[0])
    if (v4 != null) {
        val len = parts[1].toIntOrNull() ?: return false
        if (len !in 1..32) return false
        val b0 = v4[0].toInt() and 0xff
        val isZero = v4.all { it == 0.toByte() }
        val isBroadcast = v4.all { (it.toInt() and 0xff) == 0xff }
        return !isZero && b0 != 127 && (b0 and 0xf0) != 224 && !isBroadcast
    }
    val v6 = parseIPv6Address(parts[0]) ?: return false
    val len = parts[1].toIntOrNull() ?: return false
    if (len !in 1..128) return false
    val isZero = v6.all { it == 0.toByte() }
    val isLoopback = v6.dropLast(1).all { it == 0.toByte() } && v6.last() == 1.toByte()
    val b0 = v6[0].toInt() and 0xff
    val b1 = v6[1].toInt() and 0xff
    val isMulticast = b0 == 0xff
    val isLinkLocal = b0 == 0xfe && (b1 and 0xc0) == 0x80
    return !isZero && !isLoopback && !isMulticast && !isLinkLocal
}
