package portamobile

import android.content.Context
import java.io.IOException
import java.util.concurrent.atomic.AtomicLong

fun interface Protector {
    fun prepare(fd: Int): String
}

fun interface ProofProvider {
    fun proof(method: String, path: String): String
}

internal enum class NativeFailureKind {
    TRANSPORT_UNAVAILABLE,
    RETRYABLE,
    INTERCEPTED,
    PERMANENT,
}

internal fun nativeFailureKind(message: String): NativeFailureKind {
    val normalized = message.removePrefix("Rust error: ")
    return when {
        normalized.startsWith("transport unavailable: ") ->
            NativeFailureKind.TRANSPORT_UNAVAILABLE
        normalized.startsWith("intercepted: ") ->
            NativeFailureKind.INTERCEPTED
        normalized.startsWith("retryable: ") || normalized == "tunnel is closed" ->
            NativeFailureKind.RETRYABLE
        else -> NativeFailureKind.PERMANENT
    }
}

data class ResolvedEndpoint(
    val server: String,
    val remoteAddress: String,
    val transport: String = "",
    val thumbprint: String = "",
    val sni: String = "",
    val wsPath: String = "",
    val echConfig: String = "",
    val evasion: String = "",
    val dohUrls: List<String> = emptyList(),
    val weight: Int = 100,
)

class Dialer internal constructor(handle: Long) : AutoCloseable {
    private val handle = AtomicLong(handle)

    fun resolveCandidates(
        configJson: String,
        protector: Protector,
    ): List<ResolvedEndpoint> {
        val activeHandle = handle.get()
        if (activeHandle == 0L) throw IOException("tunnel dialer is closed")
        val raw = Portamobile.callNative {
            Portamobile.resolveCandidates(activeHandle, configJson, protector)
        }
        val array = org.json.JSONArray(raw)
        return (0 until array.length()).map { index ->
            val obj = array.getJSONObject(index)
            val dohArray = obj.optJSONArray("dohUrls")
            val dohUrls = if (dohArray != null) {
                (0 until dohArray.length()).mapNotNull { i ->
                    dohArray.optString(i).takeIf { it.isNotEmpty() }
                }
            } else {
                emptyList()
            }
            ResolvedEndpoint(
                server = obj.getString("server"),
                remoteAddress = obj.getString("remoteAddress"),
                transport = obj.optString("transport"),
                thumbprint = obj.optString("thumbprint"),
                sni = obj.optString("sni"),
                wsPath = obj.optString("wsPath"),
                echConfig = obj.optString("echConfig"),
                evasion = obj.optJSONObject("evasion")?.toString() ?: "",
                dohUrls = dohUrls,
                weight = obj.optInt("weight", 100),
            )
        }
    }

    fun dial(
        server: String,
        token: String,
        remoteIP: String,
        proofProvider: ProofProvider,
        protector: Protector,
        transport: String = "auto",
        thumbprint: String = "",
        tlsSni: String = "",
        wsPath: String = "",
        bypassChina: Boolean = false,
        excludeRoutes: List<String> = emptyList(),
        dohUrls: List<String> = emptyList(),
        evasion: String = "",
        tlsEch: String = "",
        echConfig: String = "",
    ): Session {
        val activeHandle = handle.get()
        if (activeHandle == 0L) throw IOException("tunnel dialer is closed")
        return Session(
            Portamobile.callNative {
                Portamobile.dial(
                    activeHandle,
                    server,
                    token,
                    remoteIP,
                    transport,
                    thumbprint,
                    tlsSni,
                    wsPath,
                    bypassChina,
                    excludeRoutes,
                    dohUrls,
                    evasion,
                    tlsEch,
                    echConfig,
                    proofProvider,
                    protector,
                )
            },
        )
    }

    /**
     * Sends the device key's attestation [certificates] (DER, leaf first) to
     * the gateway, which records the key as hardware-protected when they
     * hold. Returns the gateway's JSON verdict.
     */
    fun attest(
        server: String,
        token: String,
        remoteIP: String,
        certificates: List<ByteArray>,
        proofProvider: ProofProvider,
        protector: Protector,
        tlsSni: String = "",
        thumbprint: String = "",
        dohUrls: List<String> = emptyList(),
        evasion: String = "",
        tlsEch: String = "",
        echConfig: String = "",
    ): String {
        val activeHandle = handle.get()
        if (activeHandle == 0L) throw IOException("tunnel dialer is closed")
        val encoder = java.util.Base64.getUrlEncoder().withoutPadding()
        return Portamobile.callNative {
            Portamobile.attest(
                activeHandle,
                server,
                token,
                remoteIP,
                certificates.joinToString(",") { encoder.encodeToString(it) },
                tlsSni,
                thumbprint,
                dohUrls,
                evasion,
                tlsEch,
                echConfig,
                proofProvider,
                protector,
            )
        }
    }

    override fun close() {
        val activeHandle = handle.getAndSet(0)
        if (activeHandle != 0L) Portamobile.closeDialer(activeHandle)
    }
}

class Session internal constructor(handle: Long) : AutoCloseable {
    private val handle = AtomicLong(handle)

    fun send(packet: ByteArray) {
        Portamobile.callNative { Portamobile.sessionSend(requireHandle(), packet) }
    }

    fun receive(): ByteArray =
        Portamobile.callNative { Portamobile.sessionReceive(requireHandle()) }

    /**
     * Runs the zero-copy native Rust TUN pump directly against Android's TUN
     * file descriptor (blocking until the tunnel ends or is cancelled).
     */
    fun runTun(tunFd: Int, excludeDomains: List<String> = emptyList()) {
        Portamobile.callNative {
            Portamobile.sessionRunTun(requireHandle(), tunFd, excludeDomains.joinToString(","))
        }
    }

    /** Hot-swaps the active TUN descriptor without dropping the tunnel session. */
    fun updateTunFd(tunFd: Int) {
        Portamobile.callNative { Portamobile.sessionUpdateTunFd(requireHandle(), tunFd) }
    }

    fun setFailClosed(enabled: Boolean) {
        val h = handle.get()
        if (h != 0L) Portamobile.sessionSetFailClosed(h, enabled)
    }

    /** Returns `(uploadedBytes, downloadedBytes)` from the native TUN pump, or null if closed. */
    fun stats(): Pair<Long, Long>? {
        val h = handle.get()
        if (h == 0L) return null
        val raw = runCatching { Portamobile.sessionStats(h) }.getOrNull() ?: return null
        val parts = raw.split('|')
        if (parts.size != 2) return null
        val up = parts[0].toLongOrNull() ?: return null
        val down = parts[1].toLongOrNull() ?: return null
        return up to down
    }

    fun setPowerSave(enabled: Boolean) {
        val h = handle.get()
        if (h != 0L) Portamobile.sessionSetPowerSave(h, enabled)
    }

    /**
     * Attempts live QUIC connection migration onto the physical network bound
     * by [protector]; returns true when the migrated path validated cleanly.
     */
    fun migrateNetwork(protector: Protector): Boolean {
        val h = handle.get()
        if (h == 0L) return false
        return runCatching { Portamobile.sessionMigrateNetwork(h, protector) }.getOrDefault(false)
    }

    /**
     * Polls dynamically learned wildcard-domain bypass CIDRs; returns null
     * when unchanged since [lastVersion].
     */
    fun pollDynamicExcludes(lastVersion: Long): Pair<Long, List<String>>? {
        val h = handle.get()
        if (h == 0L) return null
        val raw = runCatching { Portamobile.sessionDynamicExcludes(h, lastVersion) }.getOrNull().orEmpty()
        if (raw.isEmpty()) return null
        val sep = raw.indexOf('|')
        if (sep <= 0) return null
        val version = raw.substring(0, sep).toLongOrNull() ?: return null
        val list = raw.substring(sep + 1).split(',').map { it.trim() }.filter { it.isNotEmpty() }
        return version to list
    }

    fun address(): String =
        Portamobile.callNative { Portamobile.sessionAddress(requireHandle()) }

    /** The tunnel's IPv6 address, or an empty string without IPv6. */
    fun address6(): String =
        Portamobile.callNative { Portamobile.sessionAddress6(requireHandle()) }

    fun prefixLength(): Int =
        Portamobile.callNative { Portamobile.sessionPrefixLength(requireHandle()) }

    fun mtu(): Int =
        Portamobile.callNative { Portamobile.sessionMTU(requireHandle()) }

    fun dns(): String =
        Portamobile.callNative { Portamobile.sessionDNS(requireHandle()) }

    fun automaticMTU(): Boolean =
        Portamobile.callNative { Portamobile.sessionAutomaticMTU(requireHandle()) }

    fun maximumMTU(): Int =
        Portamobile.callNative { Portamobile.sessionMaximumMTU(requireHandle()) }

    fun packetDeliveryMode(): String =
        Portamobile.callNative { Portamobile.sessionPacketDeliveryMode(requireHandle()) }

    fun transport(): String =
        Portamobile.callNative { Portamobile.sessionTransport(requireHandle()) }

    /** Split-tunnel routing encoded as `route,route|domain,domain`; empty routes mean a full tunnel. */
    fun routing(): String =
        Portamobile.callNative { Portamobile.sessionRouting(requireHandle()) }

    /** Devices reached directly, as `address via endpoint` joined by commas. */
    fun directPeers(): String =
        Portamobile.callNative { Portamobile.sessionDirectPeers(requireHandle()) }

    /** Account limits encoded as `expires|quota|used|rate`; empty fields are unset. */
    fun accountStatus(): String =
        Portamobile.callNative { Portamobile.sessionAccount(requireHandle()) }

    override fun close() {
        val activeHandle = handle.getAndSet(0)
        if (activeHandle != 0L) Portamobile.closeSession(activeHandle)
    }

    private fun requireHandle(): Long =
        handle.get().takeIf { it != 0L } ?: throw IOException("tunnel is closed")
}

object Portamobile {
    init {
        System.loadLibrary("porta_android")
    }

    fun initialize(context: Context) {
        callNative { nativeInitialize(context.applicationContext) }
    }

    fun version(): String = callNative { nativeVersion() }

    fun newDialer(): Dialer = Dialer(callNative { nativeNewDialer() })

    fun notifyNetworkChange() = callNative { nativeNotifyNetworkChange() }

    fun evasionTelemetry(): String = callNative { nativeEvasionTelemetry() }

    fun deviceID(publicKey: ByteArray): String =
        callNative { nativeDeviceIDFromPublicKey(publicKey) }

    fun deviceProofMessage(
        token: String,
        method: String,
        path: String,
        deviceID: String,
        deviceName: String,
        timestamp: String,
        nonce: String,
    ): ByteArray = callNative {
        nativeDeviceProofMessage(
            token,
            method,
            path,
            deviceID,
            deviceName,
            timestamp,
            nonce,
        )
    }

    fun isTransportUnavailable(message: String): Boolean =
        nativeFailureKind(message) == NativeFailureKind.TRANSPORT_UNAVAILABLE

    fun isIntercepted(message: String): Boolean =
        nativeFailureKind(message) == NativeFailureKind.INTERCEPTED

    fun isRetryable(message: String): Boolean =
        nativeFailureKind(message).let {
            it == NativeFailureKind.RETRYABLE || it == NativeFailureKind.TRANSPORT_UNAVAILABLE
        }

    internal fun <T> callNative(block: () -> T): T =
        try {
            block()
        } catch (error: RuntimeException) {
            throw IOException(normalizeMessage(error), error)
        }

    internal fun resolveCandidates(
        dialer: Long,
        configJson: String,
        protector: Protector,
    ): String = nativeResolveCandidates(dialer, configJson, protector)

    internal fun dial(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        transport: String,
        thumbprint: String,
        tlsSni: String,
        wsPath: String,
        bypassChina: Boolean,
        excludeRoutes: List<String>,
        dohUrls: List<String>,
        evasion: String,
        tlsEch: String,
        echConfig: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): Long = when {
        evasion.isNotEmpty() || tlsEch.isNotEmpty() || echConfig.isNotEmpty() -> nativeDialWithEvasionOptions(
            dialer,
            server,
            token,
            remoteIP,
            transport.ifEmpty { "auto" },
            thumbprint,
            tlsSni,
            wsPath,
            bypassChina,
            excludeRoutes.joinToString(","),
            dohUrls.joinToString(","),
            evasion,
            tlsEch,
            echConfig,
            proofProvider,
            protector,
        )
        tlsSni.isNotEmpty() || wsPath.isNotEmpty() || bypassChina || excludeRoutes.isNotEmpty() || dohUrls.isNotEmpty() -> nativeDialWithFullOptions(
            dialer,
            server,
            token,
            remoteIP,
            transport.ifEmpty { "auto" },
            thumbprint,
            tlsSni,
            wsPath,
            bypassChina,
            excludeRoutes.joinToString(","),
            dohUrls.joinToString(","),
            proofProvider,
            protector,
        )
        thumbprint.isNotEmpty() -> nativeDialWithOptions(
            dialer,
            server,
            token,
            remoteIP,
            transport.ifEmpty { "auto" },
            thumbprint,
            proofProvider,
            protector,
        )
        transport.isEmpty() || transport == "auto" -> nativeDial(
            dialer,
            server,
            token,
            remoteIP,
            proofProvider,
            protector,
        )
        else -> nativeDialWithTransport(
            dialer,
            server,
            token,
            remoteIP,
            transport,
            proofProvider,
            protector,
        )
    }

    internal fun attest(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        certificates: String,
        tlsSni: String,
        thumbprint: String,
        dohUrls: List<String>,
        evasion: String,
        tlsEch: String,
        echConfig: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): String = when {
        evasion.isNotEmpty() || tlsEch.isNotEmpty() || echConfig.isNotEmpty() -> nativeAttestWithEvasionOptions(
            dialer,
            server,
            token,
            remoteIP,
            certificates,
            tlsSni,
            thumbprint,
            dohUrls.joinToString(","),
            evasion,
            tlsEch,
            echConfig,
            proofProvider,
            protector,
        )
        tlsSni.isNotEmpty() || thumbprint.isNotEmpty() || dohUrls.isNotEmpty() -> nativeAttestWithOptions(
            dialer,
            server,
            token,
            remoteIP,
            certificates,
            tlsSni,
            thumbprint,
            dohUrls.joinToString(","),
            proofProvider,
            protector,
        )
        else -> nativeAttest(dialer, server, token, remoteIP, certificates, proofProvider, protector)
    }

    /** Milliseconds the gateway at [server] takes to accept [remoteIP], or null; see nativeProbe. */
    internal fun probe(server: String, remoteIP: String, timeoutMillis: Int, protector: Protector): Long? =
        nativeProbe(server, remoteIP, timeoutMillis, protector).takeIf { it >= 0 }

    internal fun closeDialer(handle: Long) = nativeCloseDialer(handle)
    internal fun sessionSend(handle: Long, packet: ByteArray) = nativeSessionSend(handle, packet)
    internal fun sessionReceive(handle: Long): ByteArray = nativeSessionReceive(handle)
    internal fun sessionRunTun(handle: Long, tunFd: Int, excludeDomainsCsv: String) =
        nativeSessionRunTun(handle, tunFd, excludeDomainsCsv)
    internal fun sessionUpdateTunFd(handle: Long, tunFd: Int) =
        nativeSessionUpdateTunFd(handle, tunFd)
    internal fun sessionSetFailClosed(handle: Long, enabled: Boolean) =
        nativeSessionSetFailClosed(handle, enabled)
    internal fun sessionStats(handle: Long): String = nativeSessionStats(handle)
    internal fun sessionSetPowerSave(handle: Long, enabled: Boolean) =
        nativeSessionSetPowerSave(handle, enabled)
    internal fun sessionMigrateNetwork(handle: Long, protector: Protector): Boolean =
        nativeSessionMigrateNetwork(handle, protector)
    internal fun sessionDynamicExcludes(handle: Long, lastVersion: Long): String =
        nativeSessionDynamicExcludes(handle, lastVersion)
    internal fun sessionAddress(handle: Long): String = nativeSessionAddress(handle)
    internal fun sessionAddress6(handle: Long): String = nativeSessionAddress6(handle)
    internal fun sessionPrefixLength(handle: Long): Int = nativeSessionPrefixLength(handle)
    internal fun sessionMTU(handle: Long): Int = nativeSessionMTU(handle)
    internal fun sessionDNS(handle: Long): String = nativeSessionDNS(handle)
    internal fun sessionAccount(handle: Long): String = nativeSessionAccount(handle)
    internal fun sessionRouting(handle: Long): String = nativeSessionRouting(handle)
    internal fun sessionDirectPeers(handle: Long): String = nativeSessionDirectPeers(handle)
    internal fun sessionAutomaticMTU(handle: Long): Boolean = nativeSessionAutomaticMTU(handle)
    internal fun sessionMaximumMTU(handle: Long): Int = nativeSessionMaximumMTU(handle)
    internal fun sessionPacketDeliveryMode(handle: Long): String =
        nativeSessionPacketDeliveryMode(handle)
    internal fun sessionTransport(handle: Long): String = nativeSessionTransport(handle)
    internal fun closeSession(handle: Long) = nativeCloseSession(handle)

    private fun normalizeMessage(error: RuntimeException): String =
        (error.message ?: "native tunnel failed").removePrefix("Rust error: ")

    @JvmStatic private external fun nativeInitialize(context: Context): Boolean
    @JvmStatic private external fun nativeVersion(): String
    @JvmStatic private external fun nativeNewDialer(): Long
    @JvmStatic private external fun nativeCloseDialer(handle: Long)
    @JvmStatic private external fun nativeNotifyNetworkChange()
    @JvmStatic private external fun nativeDeviceIDFromPublicKey(publicKey: ByteArray): String
    @JvmStatic private external fun nativeDeviceProofMessage(
        token: String,
        method: String,
        path: String,
        deviceID: String,
        deviceName: String,
        timestamp: String,
        nonce: String,
    ): ByteArray
    @JvmStatic private external fun nativeAttest(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        certificates: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): String
    @JvmStatic private external fun nativeAttestWithOptions(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        certificates: String,
        tlsSni: String,
        thumbprint: String,
        dohUrlsCsv: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): String
    @JvmStatic private external fun nativeAttestWithEvasionOptions(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        certificates: String,
        tlsSni: String,
        thumbprint: String,
        dohUrlsCsv: String,
        evasion: String,
        tlsEch: String,
        echConfig: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): String
    @JvmStatic private external fun nativeEvasionTelemetry(): String
    @JvmStatic private external fun nativeProbe(
        server: String,
        remoteIP: String,
        timeoutMillis: Int,
        protector: Protector,
    ): Long
    @JvmStatic private external fun nativeResolveCandidates(
        dialer: Long,
        configJson: String,
        protector: Protector,
    ): String
    @JvmStatic private external fun nativeDial(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): Long
    @JvmStatic private external fun nativeDialWithTransport(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        transport: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): Long
    @JvmStatic private external fun nativeDialWithOptions(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        transport: String,
        thumbprint: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): Long
    @JvmStatic private external fun nativeDialWithFullOptions(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        transport: String,
        thumbprint: String,
        tlsSni: String,
        wsPath: String,
        bypassChina: Boolean,
        excludeRoutesCsv: String,
        dohUrlsCsv: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): Long
    @JvmStatic private external fun nativeDialWithEvasionOptions(
        dialer: Long,
        server: String,
        token: String,
        remoteIP: String,
        transport: String,
        thumbprint: String,
        tlsSni: String,
        wsPath: String,
        bypassChina: Boolean,
        excludeRoutesCsv: String,
        dohUrlsCsv: String,
        evasion: String,
        tlsEch: String,
        echConfig: String,
        proofProvider: ProofProvider,
        protector: Protector,
    ): Long
    @JvmStatic private external fun nativeSessionSend(handle: Long, packet: ByteArray)
    @JvmStatic private external fun nativeSessionReceive(handle: Long): ByteArray
    @JvmStatic private external fun nativeSessionRunTun(handle: Long, tunFd: Int, excludeDomainsCsv: String)
    @JvmStatic private external fun nativeSessionUpdateTunFd(handle: Long, tunFd: Int)
    @JvmStatic private external fun nativeSessionSetFailClosed(handle: Long, enabled: Boolean)
    @JvmStatic private external fun nativeSessionStats(handle: Long): String
    @JvmStatic private external fun nativeSessionSetPowerSave(handle: Long, enabled: Boolean)
    @JvmStatic private external fun nativeSessionMigrateNetwork(handle: Long, protector: Protector): Boolean
    @JvmStatic private external fun nativeSessionDynamicExcludes(handle: Long, lastVersion: Long): String
    @JvmStatic private external fun nativeSessionAddress(handle: Long): String
    @JvmStatic private external fun nativeSessionAddress6(handle: Long): String
    @JvmStatic private external fun nativeSessionPrefixLength(handle: Long): Int
    @JvmStatic private external fun nativeSessionMTU(handle: Long): Int
    @JvmStatic private external fun nativeSessionDNS(handle: Long): String
    @JvmStatic private external fun nativeSessionAccount(handle: Long): String
    @JvmStatic private external fun nativeSessionRouting(handle: Long): String
    @JvmStatic private external fun nativeSessionDirectPeers(handle: Long): String
    @JvmStatic private external fun nativeSessionAutomaticMTU(handle: Long): Boolean
    @JvmStatic private external fun nativeSessionMaximumMTU(handle: Long): Int
    @JvmStatic private external fun nativeSessionPacketDeliveryMode(handle: Long): String
    @JvmStatic private external fun nativeSessionTransport(handle: Long): String
    @JvmStatic private external fun nativeCloseSession(handle: Long)
}
