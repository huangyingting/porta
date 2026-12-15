package dev.porta.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import java.net.InetAddress
import portamobile.Portamobile
import portamobile.Dialer
import portamobile.NativeFailureKind
import portamobile.Protector
import portamobile.ProofProvider
import portamobile.ResolvedEndpoint
import portamobile.Session
import portamobile.nativeFailureKind
import java.io.EOFException
import java.io.FileDescriptor
import java.io.IOException
import java.net.URI
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import org.json.JSONArray
import org.json.JSONObject

class TunnelService : VpnService() {
    private val running = AtomicBoolean(false)
    @Volatile private var latestStartId = -1
    private val generation = AtomicLong(0)
    private val uploadedBytes = AtomicLong(0)
    private val downloadedBytes = AtomicLong(0)
    private val sessionUploadedBase = AtomicLong(0)
    private val sessionDownloadedBase = AtomicLong(0)
    private val descriptor = AtomicReference<ParcelFileDescriptor?>()
    private val vpnReaderFailure = AtomicReference<Exception?>()
    private val failClosed = AtomicBoolean(false)
    private val powerSaveMode = AtomicBoolean(false)
    private val migratingNetwork = AtomicBoolean(false)
    private val idleMonitorLock = Object()
    private val standbyPipeLock = Object()
    private var standbyWakeWriteFd: FileDescriptor? = null
    private val lastConnectedEndpoint = AtomicReference<ResolvedEndpoint?>()
    private val standbyFastWake = AtomicBoolean(false)
    private var powerReceiverRegistered = false
    @Volatile private var activeBaseVpnConfig: VpnConfiguration? = null
    private val selectedNetwork = AtomicReference<Network?>()
    private val preferredNetwork = AtomicReference<Network?>()

    private val powerSaveReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            refreshPowerSaveState()
        }
    }
    private val uplinkPacketPool = PacketBufferPool(
        bufferSize = MAX_VPN_PACKET_SIZE,
        maxCachedBuffers = 128,
    )
    private val outboundPackets = BoundedPacketQueue(
        PacketQueueConfig(
            maxPackets = 512,
            maxBytes = 512 * MAX_VPN_PACKET_SIZE,
            tcpMaxAgeMillis = 0,
            datagramMaxAgeMillis = 0,
            controlMaxAgeMillis = 0,
            replacementPolicy = PacketQueueReplacementPolicy.DROP_OLDEST,
        ),
    )
    private val nativeSession = AtomicReference<Session?>()
    private val nativeDialer = AtomicReference<Dialer?>()
    private var worker: Thread? = null
    private var statsWorker: Thread? = null
    private var vpnReader: Thread? = null
    private var vpnConfiguration: VpnConfiguration? = null

    override fun onCreate() {
        super.onCreate()
        Portamobile.initialize(this)
        createNotificationChannel()
        registerPowerSaveReceiver()
    }

    private fun registerPowerSaveReceiver() {
        if (powerReceiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(powerSaveReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(powerSaveReceiver, filter)
        }
        powerReceiverRegistered = true
        refreshPowerSaveState()
    }

    private fun unregisterPowerSaveReceiver() {
        if (!powerReceiverRegistered) return
        powerReceiverRegistered = false
        try {
            unregisterReceiver(powerSaveReceiver)
        } catch (_: IllegalArgumentException) {
        }
    }

    private fun refreshPowerSaveState() {
        val pm = getSystemService(PowerManager::class.java)
        val lowPower = pm != null && (!pm.isInteractive || pm.isDeviceIdleMode)
        if (powerSaveMode.getAndSet(lowPower) != lowPower) {
            nativeSession.get()?.setPowerSave(lowPower)
            wakeStatsWorker()
            synchronized(idleMonitorLock) {
                idleMonitorLock.notifyAll()
            }
            if (!lowPower) {
                // Screen turned back on: pre-warm immediately out of idle standby
                // before the user finishes unlocking the device.
                wakeIdleStandby()
            }
        }
    }

    private fun wakeIdleStandby() {
        synchronized(standbyPipeLock) {
            val fd = standbyWakeWriteFd ?: return
            runCatching { Os.write(fd, byteArrayOf(1), 0, 1) }
        }
    }

    @Synchronized
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        if (intent?.action == ACTION_STOP) {
            VpnProfileStore(this).setLastActiveProfileId(null)
            stopTunnel("Disconnected")
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SWITCH_FASTEST) {
            if (running.get()) {
                logEvent("Re-probing gateways for fastest exit")
                lastConnectedEndpoint.set(null)
                standbyFastWake.set(false)
                runCatching { Portamobile.notifyNetworkChange() }
                wakeIdleStandby()
                cancelCurrentTransportAttempt()
            }
            return START_STICKY
        }
        if (intent?.action == ACTION_WAKE_STANDBY) {
            wakeIdleStandby()
            synchronized(idleMonitorLock) { idleMonitorLock.notifyAll() }
            return START_STICKY
        }
        val effectiveIntent = when {
            intent?.action == ACTION_START -> intent
            intent == null || intent.action == SERVICE_INTERFACE -> {
                val store = VpnProfileStore(this)
                val isStickyRestart = intent == null
                val restartProfile = selectRestartProfile(
                    profiles = store.profiles(),
                    lastActiveId = store.lastActiveProfileId(),
                    selectedId = store.selectedProfileId(),
                    isStickyRestart = isStickyRestart,
                )
                if (restartProfile == null) {
                    logEvent("Always-On VPN start skipped: no saved profile configured")
                    return START_NOT_STICKY
                }
                logEvent(
                    if (isStickyRestart) "Resuming VPN profile ${restartProfile.name} after service restart"
                    else "Always-On VPN starting saved profile ${restartProfile.name}",
                )
                startIntent(this, restartProfile)
            }
            else -> return START_NOT_STICKY
        }
        if (running.getAndSet(true)) return START_STICKY
        val runGeneration = nextSessionId.incrementAndGet()
        generation.set(runGeneration)

        val server = effectiveIntent.getStringExtra(EXTRA_SERVER).orEmpty()
        val token = effectiveIntent.getStringExtra(EXTRA_TOKEN).orEmpty()
        val profileId = effectiveIntent.getStringExtra(EXTRA_PROFILE_ID).orEmpty()
        val profileLabel = effectiveIntent.getStringExtra(EXTRA_PROFILE_NAME).orEmpty()
        val backupServers = effectiveIntent.getStringArrayExtra(EXTRA_BACKUP_SERVERS)
            ?.filter(::isHttpsOrigin)?.take(16).orEmpty()
        val manifestUrls = effectiveIntent.getStringArrayExtra(EXTRA_MANIFEST_URLS)
            ?.map { it.trim() }
            ?.filter { it.startsWith("https://") || it.startsWith("dns:") || it.startsWith("inline:") }
            ?.take(16)
            .orEmpty()
        val manifestKey = effectiveIntent.getStringExtra(EXTRA_MANIFEST_KEY)?.trim().orEmpty()
        val manifestSecret = effectiveIntent.getStringExtra(EXTRA_MANIFEST_SECRET).orEmpty()
        val dohUrls = effectiveIntent.getStringArrayExtra(EXTRA_DOH_URLS)
            ?.map { it.trim() }
            ?.filter { it == "auto" || it.startsWith("https://") }
            ?.take(8)
            .orEmpty()
        val originRelays = effectiveIntent.getStringArrayExtra(EXTRA_RELAYS)
            ?.filter(::isOriginRelayMapping)
            ?.take(16)
            .orEmpty()
        val hasManifest = manifestUrls.isNotEmpty() && manifestKey.isNotBlank()
        if ((server.isEmpty() && !hasManifest) ||
            (server.isNotEmpty() && !isHttpsOrigin(server)) ||
            !isValidToken(token)
        ) {
            logEvent("Connection rejected: invalid profile configuration")
            stopTunnel("Invalid tunnel configuration")
            return START_NOT_STICKY
        }
        val endpointLabel = server.ifEmpty { manifestUrls.firstOrNull().orEmpty() }
        currentProfileId = profileId.ifBlank { endpointLabel }
        if (profileId.isNotBlank()) {
            VpnProfileStore(this).setLastActiveProfileId(profileId)
        }
        currentProfileName = profileLabel.ifBlank {
            if (server.isNotEmpty()) profileName(server) else "Porta"
        }
        currentAllowLan = effectiveIntent.getBooleanExtra(EXTRA_ALLOW_LAN, false)
        currentAppMode = AppMode.fromCode(effectiveIntent.getStringExtra(EXTRA_APP_MODE))
        currentApps = effectiveIntent.getStringArrayExtra(EXTRA_APPS)
            ?.filter(::isPackageName)?.take(MAX_PROFILE_APPS).orEmpty()
        currentRelay = effectiveIntent.getStringExtra(EXTRA_RELAY)?.trim()?.takeIf(::isRelayAddress).orEmpty()
        currentRelays = originRelays
        currentManifestUrls = manifestUrls
        currentManifestKey = manifestKey
        currentManifestSecret = manifestSecret
        currentDohUrls = dohUrls
        currentTransport = normalizeProfileTransport(effectiveIntent.getStringExtra(EXTRA_TRANSPORT))
        currentWsPath = effectiveIntent.getStringExtra(EXTRA_WS_PATH)?.trim()?.takeIf(::isWsPath).orEmpty()
        currentTlsSni = normalizeTlsSni(effectiveIntent.getStringExtra(EXTRA_TLS_SNI)?.trim().orEmpty()).orEmpty()
        currentThumbprint = normalizeThumbprint(effectiveIntent.getStringExtra(EXTRA_THUMBPRINT)?.trim().orEmpty()).orEmpty()
        currentBypassChina = effectiveIntent.getBooleanExtra(EXTRA_BYPASS_CHINA, false)
        val rawExcludeRoutes = effectiveIntent.getStringArrayExtra(EXTRA_EXCLUDE_ROUTES)
            ?.map { it.trim() }
            ?.filter(::isExcludedPrefix)
            ?.take(64)
            .orEmpty()
        val excludeDomains = effectiveIntent.getStringArrayExtra(EXTRA_EXCLUDE_DOMAINS)
            ?.mapNotNull(::normalizeExcludeDomain)
            ?.distinct()
            ?.take(64)
            .orEmpty()
        currentExcludeRoutes = rawExcludeRoutes
        currentExcludeDomains = excludeDomains
        currentEvasion = normalizeProfileEvasion(effectiveIntent.getStringExtra(EXTRA_EVASION))
        currentTlsEch = normalizeProfileTlsEch(effectiveIntent.getStringExtra(EXTRA_TLS_ECH))
        currentEchConfig = normalizeEchConfig(effectiveIntent.getStringExtra(EXTRA_ECH_CONFIG)?.trim().orEmpty()).orEmpty()
        currentSessionId = runGeneration
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification("Connecting"), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification("Connecting"))
        }
        val deviceIdentity = try {
            androidDeviceIdentity(this)
        } catch (error: DeviceIdentityUnavailableException) {
            logEvent("Device identity failed: ${error.message.orEmpty()}")
            stopTunnel(getString(R.string.device_identity_unavailable))
            return START_NOT_STICKY
        }
        val clientId = deviceIdentity.id
        uploadedBytes.set(0)
        downloadedBytes.set(0)
        sessionUploadedBase.set(0)
        sessionDownloadedBase.set(0)
        failClosed.set(false)
        activeBaseVpnConfig = null
        currentSnapshot = TrafficSnapshot()
        resetConnectionDetailsState()
        logEvent("Porta ${Portamobile.version()}; protocol ${PacketFraming.VERSION}")
        logEvent(
            "Device: ${redactDiagnosticMessage(deviceIdentity.name, token)} " +
                "(${redactDiagnosticMessage(clientId, token)}; " +
                if (deviceIdentity.hardwareBacked) "hardware-backed key)" else "Android Keystore key)",
        )
        logEvent("Connecting ${currentProfileName} to ${redactDiagnosticMessage(endpointLabel, token)}")

        sendStatus("Connecting")
        startStats(runGeneration)
        val initialServers = buildList {
            if (server.isNotEmpty()) add(server)
            addAll(backupServers)
        }
        worker = Thread(
            { runTunnel(initialServers, token, deviceIdentity, runGeneration, startId) },
            "porta-transport",
        ).also { it.start() }
        return START_STICKY
    }

    override fun onRevoke() {
        VpnProfileStore(this).setLastActiveProfileId(null)
        stopTunnel("VPN permission revoked")
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterPowerSaveReceiver()
        stopTunnel("Disconnected")
        super.onDestroy()
    }

    private fun runTunnel(
        servers: List<String>,
        token: String,
        initialIdentity: AndroidDeviceIdentity,
        runGeneration: Long,
        startId: Int,
    ) {
        var deviceIdentity = initialIdentity
        val clientId = deviceIdentity.id
        val backoff = ReconnectBackoff(clientId)
        var lastAttemptNetwork: Network? = null
        var finalStatus = "Disconnected"
        var retainVpn = false
        try {
            while (isRunActive(runGeneration)) {
                val network = underlyingNetwork()
                if (network == null) {
                    logEvent("No usable underlying network")
                    if (!waitForRetry("Waiting for a network", backoff.nextDelayMillis(), runGeneration)) break
                    continue
                }
                if (lastAttemptNetwork != null && lastAttemptNetwork != network) {
                    runCatching { Portamobile.notifyNetworkChange() }
                    lastConnectedEndpoint.set(null)
                    standbyFastWake.set(false)
                    backoff.reset()
                }
                lastAttemptNetwork = network
                val attemptToken = synchronized(this) {
                    if (!isRunActive(runGeneration)) return
                    selectedNetwork.set(network)
                    preferredNetwork.compareAndSet(network, null)
                    setUnderlyingNetworks(arrayOf(network))
                    beginConnectionAttempt(runGeneration)
                }
                val selectedNetworkType = networkType(network)
                val attemptActive = AtomicBoolean(true)
                val networkChange = AtomicReference<IOException?>()
                var networkCallback: SelectedNetworkCallbacks? = null
                var attemptConnectedAt = 0L
                try {
                    networkCallback = registerSelectedNetworkCallback(
                        network,
                        attemptActive,
                        runGeneration,
                    ) { reason ->
                        if (networkChange.compareAndSet(null, IOException(reason))) {
                            cancelCurrentTransportAttempt()
                        }
                    }
                    val reconnecting = descriptor.get() != null
                    updateConnectionStatus(if (reconnecting) "Reconnecting" else "Connecting", runGeneration)
                    logEvent(formatAttemptEvent("Automatic HTTP/3 or HTTP/2", selectedNetworkType))
                    connectNativeOnce(
                        servers,
                        token,
                        deviceIdentity,
                        network,
                        attemptActive,
                        attemptToken,
                        selectedNetworkType,
                        runGeneration,
                    ) {
                        attemptConnectedAt = System.currentTimeMillis()
                    }
                    networkChange.get()?.let { throw it }
                } catch (_: HardwareKeyUpgradeRequired) {
                    if (!isRunActive(runGeneration)) break
                    clearConnectionDetails(attemptToken)
                    deviceIdentity = try {
                        logEvent("The account requires a hardware-attested key; creating one for this device")
                        upgradeToAttestedKey(this)
                    } catch (error: DeviceIdentityUnavailableException) {
                        val detail = safeErrorMessage(error, token)
                        retainVpn = descriptor.get() != null
                        finalStatus = if (retainVpn) {
                            "Connection blocked: $detail"
                        } else {
                            "Connection rejected: $detail"
                        }
                        logEvent(finalStatus)
                        break
                    }
                    if (deviceIdentity.attestation.isEmpty()) {
                        val detail = getString(R.string.hardware_key_unavailable)
                        retainVpn = descriptor.get() != null
                        finalStatus = if (retainVpn) {
                            "Connection blocked: $detail"
                        } else {
                            "Connection rejected: $detail"
                        }
                        logEvent(finalStatus)
                        break
                    }
                } catch (error: PermanentTunnelException) {
                    if (!isRunActive(runGeneration)) break
                    val detail = safeErrorMessage(error, token)
                    retainVpn = descriptor.get() != null
                    finalStatus = if (retainVpn) {
                        "Connection blocked: $detail"
                    } else {
                        "Connection rejected: $detail"
                    }
                    clearConnectionDetails(attemptToken)
                    logEvent(finalStatus)
                    break
                } catch (_: DrainMigrationRequested) {
                    if (!isRunActive(runGeneration)) break
                    lastConnectedEndpoint.set(null)
                    standbyFastWake.set(false)
                    clearConnectionDetails(attemptToken)
                    backoff.reset()
                    continue
                } catch (_: IdleStandbyRequested) {
                    if (!isRunActive(runGeneration)) break
                    // Keep the TUN interface alive (zero IP leak) while suspending
                    // the transport with 0 keepalives / 0 radio wakeups until
                    // ACTION_SCREEN_ON or a real unicast IP packet arrives on TUN.
                    waitInIdleStandby(runGeneration)
                    if (!isRunActive(runGeneration)) break
                    standbyFastWake.set(true)
                    backoff.reset()
                    continue
                } catch (error: Exception) {
                    if (!isRunActive(runGeneration)) break
                    logEvent("Connection interrupted: ${safeErrorMessage(error, token)}")
                    clearConnectionDetails(attemptToken)
                    if (attemptConnectedAt != 0L &&
                        System.currentTimeMillis() - attemptConnectedAt >= STABLE_CONNECTION_MILLIS
                    ) {
                        backoff.reset()
                    }
                    synchronized(this) {
                        if (isRunActive(runGeneration)) selectedNetwork.set(null)
                    }
                    if (networkChange.get() != null && preferredNetwork.get() != null) {
                        runCatching { Portamobile.notifyNetworkChange() }
                        backoff.reset()
                        continue
                    }
                    if (!waitForRetry("Connection lost", backoff.nextDelayMillis(), runGeneration)) break
                } finally {
                    networkCallback?.let(::unregisterNetworkCallback)
                    attemptActive.set(false)
                }
            }
        } finally {
            if (!retainVpn || !holdVpnAfterTerminalFailure(runGeneration, finalStatus)) {
                finishTunnel(runGeneration, startId, finalStatus)
            }
        }
    }

    /** Whether this device's key was verified at [server] already. */
    private fun attested(server: String, deviceId: String): Boolean =
        getSharedPreferences(ATTESTATION_PREFERENCES, MODE_PRIVATE)
            .getBoolean("${gatewayHost(server)}|$deviceId", false)

    private sealed interface AttestationOutcome {
        data object Verified : AttestationOutcome
        data class Retryable(val error: Exception, val reason: String) : AttestationOutcome
        data class Permanent(val reason: String) : AttestationOutcome
    }

    /**
     * Sends the key's attestation to [server]; distinguishes transient network /
     * HTTP 5xx / 429 failures from permanent policy/certificate rejections.
     */
    private fun attestDevice(
        dialer: Dialer,
        server: String,
        token: String,
        remoteAddress: String,
        identity: AndroidDeviceIdentity,
        proofProvider: ProofProvider,
        protector: Protector,
        tlsSni: String = "",
        thumbprint: String = "",
        dohUrls: List<String> = emptyList(),
        evasion: String = "",
        tlsEch: String = "",
        echConfig: String = "",
    ): AttestationOutcome = try {
        dialer.attest(
            server,
            token,
            remoteAddress,
            identity.attestation,
            proofProvider,
            protector,
            tlsSni,
            thumbprint,
            dohUrls,
            evasion,
            tlsEch,
            echConfig,
        )
        getSharedPreferences(ATTESTATION_PREFERENCES, MODE_PRIVATE).edit()
            .putBoolean("${gatewayHost(server)}|${identity.id}", true)
            .apply()
        logEvent("Device key verified as hardware-protected")
        AttestationOutcome.Verified
    } catch (error: Exception) {
        val reason = safeErrorMessage(error, token)
        if (nativeFailureKind(error.message.orEmpty()) != NativeFailureKind.PERMANENT) {
            AttestationOutcome.Retryable(error, reason)
        } else {
            AttestationOutcome.Permanent(reason)
        }
    }

    private fun connectNativeOnce(
        servers: List<String>,
        token: String,
        deviceIdentity: AndroidDeviceIdentity,
        network: Network,
        attemptActive: AtomicBoolean,
        attemptToken: ConnectionAttemptToken,
        selectedNetworkType: String?,
        runGeneration: Long,
        onConnected: () -> Unit,
    ) {
        val attemptStartedAt = System.nanoTime()
        if (!attemptActive.get()) throw IOException("Underlying network changed before connection")
        val protector = object : Protector {
            override fun prepare(fd: Int): String {
                if (!this@TunnelService.protect(fd)) {
                    return "configuration: Android refused to protect the transport socket"
                }
                val boundNetwork = selectedNetwork.get() ?: network
                return try {
                    ParcelFileDescriptor.fromFd(fd).use { socket ->
                        boundNetwork.bindSocket(socket.fileDescriptor)
                    }
                    ""
                } catch (error: IOException) {
                    "transport unavailable: could not bind the transport socket to the selected network"
                }
            }
        }
        val proofProvider = ProofProvider { method, path ->
            val proof = deviceIdentity.proof(token, method, path)
            JSONObject()
                .put("publicKey", proof.publicKey)
                .put("timestamp", proof.timestamp)
                .put("nonce", proof.nonce)
                .put("signature", proof.signature)
                .put("deviceName", deviceIdentity.name)
                .toString()
        }
        val dialer = Portamobile.newDialer()
        val readerFailureBeforeDial = synchronized(this) {
            if (!isRunActive(runGeneration)) {
                closeDialer(dialer)
                throw InterruptedException("Tunnel generation was replaced")
            }
            if (!nativeDialer.compareAndSet(null, dialer)) {
                closeDialer(dialer)
                throw IOException("Another native connection attempt is active")
            }
            vpnReaderFailure.get()
        }
        var session: Session? = null
        var unavailable: Exception? = null
        var retryable: Exception? = null
        var intercepted: Exception? = null
        var connected = false
        var connectedServerUrl = ""
        var manifestRefreshBuilder: ((String) -> String)? = null
        var manifestCacheWasEmpty = false
        val isFastWake = standbyFastWake.getAndSet(false)
        val fastWakeCandidate = if (isFastWake) lastConnectedEndpoint.get() else null
        var didFullResolve = fastWakeCandidate == null
        try {
            val relay = currentRelay
            val useNativeResolver = currentManifestUrls.isNotEmpty() ||
                currentDohUrls.isNotEmpty() ||
                currentRelays.isNotEmpty() ||
                currentTlsSni.isNotEmpty() ||
                currentThumbprint.isNotEmpty() ||
                currentTlsEch == "auto" ||
                currentTlsEch == "require" ||
                currentEchConfig.isNotEmpty()
            var didDohRescue = useNativeResolver || relay.isNotEmpty()
            val buildRescueConfig = {
                val rescueCacheDir = filesDir.resolve("manifests").apply { mkdirs() }
                JSONObject()
                    .put("serverUrls", JSONArray(servers))
                    .put("relays", JSONArray())
                    .put("manifestSources", JSONArray())
                    .put("manifestKey", "")
                    .put("manifestSecret", "")
                    .put("dohUrls", JSONArray(listOf("auto")))
                    .put("thumbprint", currentThumbprint)
                    .put("tlsSni", currentTlsSni)
                    .put("wsPath", currentWsPath)
                    .put("transport", currentTransport)
                    .put("evasion", currentEvasion)
                    .put("tlsEch", currentTlsEch)
                    .put("echConfig", currentEchConfig)
                    .put("cacheDir", rescueCacheDir.absolutePath)
                    .toString()
            }
            val combinedRelays = buildList {
                if (relay.isNotEmpty()) {
                    for (srv in servers) {
                        add("$srv=$relay")
                    }
                }
                addAll(currentRelays)
            }
            val resolveFullEndpoints: () -> List<ResolvedEndpoint> = {
                if (useNativeResolver) {
                    val cacheDir = filesDir.resolve("manifests").apply { mkdirs() }
                    manifestCacheWasEmpty = cacheDir.listFiles().isNullOrEmpty()
                    val resolveConfig = JSONObject()
                        .put("serverUrls", JSONArray(servers))
                        .put("relays", JSONArray(combinedRelays))
                        .put("manifestSources", JSONArray(currentManifestUrls))
                        .put("manifestKey", currentManifestKey)
                        .put("manifestSecret", currentManifestSecret)
                        .put("dohUrls", JSONArray(currentDohUrls))
                        .put("thumbprint", currentThumbprint)
                        .put("tlsSni", currentTlsSni)
                        .put("wsPath", currentWsPath)
                        .put("transport", currentTransport)
                        .put("evasion", currentEvasion)
                        .put("tlsEch", currentTlsEch)
                        .put("echConfig", currentEchConfig)
                        .put("cacheDir", cacheDir.absolutePath)
                        .toString()
                    if (currentManifestUrls.isNotEmpty() && currentManifestKey.isNotBlank()) {
                        manifestRefreshBuilder = { activeServer ->
                            val gossipSources = manifestSourcesWithActiveGatewayGossip(
                                currentManifestUrls,
                                activeServer,
                            )
                            JSONObject(resolveConfig)
                                .put("manifestSources", JSONArray(gossipSources))
                                .put("skipProbes", true)
                                .toString()
                        }
                    }
                    dialer.resolveCandidates(resolveConfig, protector).also { ordered ->
                        if (ordered.size > 1) {
                            logEvent("Gateway order: " + ordered.joinToString { endpoint ->
                                "${gatewayHost(endpoint.server) ?: endpoint.server} (${endpoint.remoteAddress})"
                            })
                        }
                    }
                } else {
                    var resolveFailure: Exception? = null
                    var poisonedSystemDns = false
                    val resolved = if (relay.isNotEmpty()) {
                        logEvent("Dialing relay $relay for ${gatewayHost(servers.first())}")
                        listOf(GatewayCandidate(servers.first(), relay))
                    } else servers.flatMap { server ->
                        val host = gatewayHost(server)
                            ?: throw PermanentTunnelException("Gateway URL has no hostname")
                        try {
                            val raw = network.getAllByName(host)
                            val usable = raw
                                .filter { addr -> isUsableResolvedEndpoint(addr, host) }
                                .mapNotNull { it.hostAddress }
                                .distinct()
                            if (raw.isNotEmpty() && usable.isEmpty()) {
                                poisonedSystemDns = true
                            }
                            usable.map { GatewayCandidate(server, it) }
                        } catch (error: UnknownHostException) {
                            resolveFailure = error
                            emptyList()
                        }
                    }
                    if (resolved.isEmpty() && relay.isEmpty()) {
                        didDohRescue = true
                        try {
                            dialer.resolveCandidates(buildRescueConfig(), protector)
                        } catch (rescueError: Exception) {
                            if (!poisonedSystemDns && resolveFailure != null) {
                                throw IOException("Could not resolve the gateway on the underlying network", resolveFailure)
                            }
                            throw rescueError
                        }
                    } else {
                        if (resolved.isEmpty()) {
                            throw IOException("Could not resolve the gateway on the underlying network", resolveFailure)
                        }
                        val latencies: List<Long?>? = if (resolved.size > 1) {
                            probeCandidates(resolved) { candidate ->
                                Portamobile.probe(candidate.server, candidate.address, GATEWAY_PROBE_TIMEOUT_MILLIS, protector)
                            }
                        } else {
                            null
                        }
                        val rescuedAfterProbe = if (latencies != null && latencies.all { it == null } && relay.isEmpty()) {
                            didDohRescue = true
                            runCatching { dialer.resolveCandidates(buildRescueConfig(), protector) }.getOrNull()
                        } else {
                            null
                        }
                        if (!rescuedAfterProbe.isNullOrEmpty()) {
                            rescuedAfterProbe
                        } else {
                            val ordered = if (latencies != null) {
                                orderCandidates(resolved, latencies).also { sorted ->
                                    logEvent("Gateway order: " + sorted.joinToString { candidate ->
                                        val latency = latencies[resolved.indexOf(candidate)]
                                        "${gatewayHost(candidate.server)} " + (latency?.let { "$it ms" } ?: "no answer")
                                    })
                                }
                            } else {
                                resolved
                            }
                            ordered.map { item ->
                                ResolvedEndpoint(
                                    server = item.server,
                                    remoteAddress = item.address,
                                    transport = currentTransport,
                                    thumbprint = currentThumbprint,
                                    sni = currentTlsSni,
                                    wsPath = currentWsPath,
                                    echConfig = currentEchConfig,
                                )
                            }
                        }
                    }
                }
            }
            val endpoints: List<ResolvedEndpoint> = if (fastWakeCandidate != null) {
                // Zero-probe fast wake from Smart Idle Standby: reuse the last verified
                // gateway IP + TLS 1.3 ClientSessionMemoryCache resumption (0 probes).
                if (currentManifestUrls.isNotEmpty() && currentManifestKey.isNotBlank()) {
                    val cacheDir = filesDir.resolve("manifests").apply { mkdirs() }
                    val baseRefresh = JSONObject()
                        .put("serverUrls", JSONArray(servers))
                        .put("relays", JSONArray(combinedRelays))
                        .put("manifestSources", JSONArray(currentManifestUrls))
                        .put("manifestKey", currentManifestKey)
                        .put("manifestSecret", currentManifestSecret)
                        .put("dohUrls", JSONArray(currentDohUrls))
                        .put("thumbprint", currentThumbprint)
                        .put("tlsSni", currentTlsSni)
                        .put("wsPath", currentWsPath)
                        .put("transport", currentTransport)
                        .put("evasion", currentEvasion)
                        .put("tlsEch", currentTlsEch)
                        .put("echConfig", currentEchConfig)
                        .put("cacheDir", cacheDir.absolutePath)
                    manifestRefreshBuilder = { activeServer ->
                        val gossipSources = manifestSourcesWithActiveGatewayGossip(
                            currentManifestUrls,
                            activeServer,
                        )
                        JSONObject(baseRefresh.toString())
                            .put("manifestSources", JSONArray(gossipSources))
                            .put("skipProbes", true)
                            .toString()
                    }
                }
                listOf(fastWakeCandidate)
            } else {
                resolveFullEndpoints()
            }

            val effectiveExcludeRoutes =
                buildEffectiveExcludeRoutes(network, runGeneration, attemptActive)
            fun endpointIdentityKey(e: ResolvedEndpoint): String =
                "${e.server}|${e.remoteAddress}|${e.transport}|${e.thumbprint}|${e.sni}|${e.wsPath}|${e.echConfig}|${e.evasion}"
            val candidateQueue = ArrayDeque(endpoints)
            val attemptedEndpoints = HashSet<String>()
            while (candidateQueue.isNotEmpty()) {
                val candidate = candidateQueue.removeFirst()
                val endpointKey = endpointIdentityKey(candidate)
                if (!attemptedEndpoints.add(endpointKey)) continue
                val server = candidate.server
                val remoteAddress = candidate.remoteAddress
                val candidateTransport = candidate.transport.ifEmpty { currentTransport }
                val candidateThumbprint = candidate.thumbprint.ifEmpty { currentThumbprint }
                val candidateSni = candidate.sni.ifEmpty { currentTlsSni }
                val candidateWsPath = candidate.wsPath.ifEmpty { currentWsPath }
                val candidateEchConfig = candidate.echConfig.ifEmpty { currentEchConfig }
                val candidateEvasion = candidate.evasion.ifEmpty { currentEvasion }
                val candidateDohUrls = candidate.dohUrls.ifEmpty { currentDohUrls }
                try {
                    if (!isRunActive(runGeneration)) throw InterruptedException("Tunnel stopped")
                    if (!attemptActive.get()) {
                        throw IOException("Underlying network changed during connection")
                    }
                    session = try {
                        dialer.dial(
                            server,
                            token,
                            remoteAddress,
                            proofProvider,
                            protector,
                            candidateTransport,
                            candidateThumbprint,
                            candidateSni,
                            candidateWsPath,
                            currentBypassChina,
                            effectiveExcludeRoutes,
                            candidateDohUrls,
                            candidateEvasion,
                            currentTlsEch,
                            candidateEchConfig,
                        )
                    } catch (error: Exception) {
                        if (accountDenialIn(error.message.orEmpty()) != AccountDenial.HARDWARE_REQUIRED) throw error
                        // Prove the key, then connect again.
                        if (deviceIdentity.attestation.isEmpty()) throw HardwareKeyUpgradeRequired()
                        when (
                            val att = attestDevice(
                                dialer,
                                server,
                                token,
                                remoteAddress,
                                deviceIdentity,
                                proofProvider,
                                protector,
                                candidateSni,
                                candidateThumbprint,
                                candidateDohUrls,
                                candidateEvasion,
                                currentTlsEch,
                                candidateEchConfig,
                            )
                        ) {
                            AttestationOutcome.Verified -> {}
                            is AttestationOutcome.Retryable -> throw att.error
                            is AttestationOutcome.Permanent -> throw PermanentTunnelException(att.reason)
                        }
                        dialer.dial(
                            server,
                            token,
                            remoteAddress,
                            proofProvider,
                            protector,
                            candidateTransport,
                            candidateThumbprint,
                            candidateSni,
                            candidateWsPath,
                            currentBypassChina,
                            effectiveExcludeRoutes,
                            candidateDohUrls,
                            candidateEvasion,
                            currentTlsEch,
                            candidateEchConfig,
                        )
                    }
                    connected = true
                    connectedServerUrl = server
                    currentConnectedServer = server
                    lastConnectedEndpoint.set(candidate)
                    if (deviceIdentity.attestation.isNotEmpty() && !attested(server, deviceIdentity.id)) {
                        when (
                            val att = attestDevice(
                                dialer,
                                server,
                                token,
                                remoteAddress,
                                deviceIdentity,
                                proofProvider,
                                protector,
                                candidateSni,
                                candidateThumbprint,
                                candidateDohUrls,
                                candidateEvasion,
                                currentTlsEch,
                                candidateEchConfig,
                            )
                        ) {
                            AttestationOutcome.Verified -> {}
                            is AttestationOutcome.Retryable -> logEvent("Device key not verified: ${att.reason}")
                            is AttestationOutcome.Permanent -> logEvent("Device key not verified: ${att.reason}")
                        }
                    }
                    break
                } catch (error: HardwareKeyUpgradeRequired) {
                    throw error
                } catch (error: PermanentTunnelException) {
                    throw error
                } catch (error: Exception) {
                    if (!isRunActive(runGeneration)) throw InterruptedException("Tunnel stopped")
                    if (!attemptActive.get()) {
                        throw IOException("Underlying network changed during connection", error)
                    }
                    if (hasNewVpnReaderFailure(readerFailureBeforeDial, vpnReaderFailure.get())) {
                        throw IOException("VPN packet reader stopped", error)
                    }
                    val message = error.message.orEmpty()
                    var nonRetryableFailure = false
                    when {
                        Portamobile.isTransportUnavailable(message) -> unavailable = error
                        // TLS interception (e.g., captive portal) may affect one gateway or the
                        // whole network; try remaining gateways before deciding whether to retry.
                        Portamobile.isIntercepted(message) -> intercepted = error
                        // Fail over to the next gateway or endpoint.
                        Portamobile.isRetryable(message) -> retryable = error
                        !didFullResolve && accountDenialIn(message) == null -> {
                            // Fast-wake cached endpoint may have stale manifest params (wsPath,
                            // echConfig, thumbprint, reassigned IP); refresh before failing closed.
                            nonRetryableFailure = true
                        }
                        else -> throw PermanentTunnelException(message.ifBlank { "Native tunnel rejected" })
                    }
                    if (candidateQueue.isEmpty() && !didFullResolve) {
                        didFullResolve = true
                        lastConnectedEndpoint.set(null)
                        val resolvedFallback = runCatching { resolveFullEndpoints() }.getOrNull().orEmpty()
                        for (next in resolvedFallback) {
                            if (endpointIdentityKey(next) !in attemptedEndpoints) {
                                candidateQueue.addLast(next)
                            }
                        }
                    }
                    if (nonRetryableFailure) {
                        if (candidateQueue.isEmpty()) {
                            throw PermanentTunnelException(message.ifBlank { "Native tunnel rejected" })
                        }
                        continue
                    }
                    if (candidateQueue.isEmpty() && !didDohRescue) {
                        didDohRescue = true
                        val rescued = runCatching {
                            dialer.resolveCandidates(buildRescueConfig(), protector)
                        }.getOrNull().orEmpty()
                        for (next in rescued) {
                            if (endpointIdentityKey(next) !in attemptedEndpoints) {
                                candidateQueue.addLast(next)
                            }
                        }
                    }
                }
            }
        } finally {
            if (!connected) {
                nativeDialer.compareAndSet(dialer, null)
                closeDialer(dialer)
            }
        }
        val activeSession = session
            ?: retryable?.let { throw IOException(it.message, it) }
            ?: unavailable?.let { throw IOException(it.message, it) }
            ?: intercepted?.let { err ->
                // If leak protection is already established, keep retrying so the tunnel
                // recovers once the user signs in instead of permanently blackholing.
                if (descriptor.get() != null) {
                    throw IOException(err.message ?: "Network sign-in required", err)
                }
                throw PermanentTunnelException(err.message ?: "Network sign-in required")
            }
            ?: throw IOException("No supported tunnel transport is available")
        synchronized(this) {
            if (!isRunActive(runGeneration) || !nativeSession.compareAndSet(null, activeSession)) {
                nativeDialer.compareAndSet(dialer, null)
                closeDialer(dialer)
                activeSession.close()
                throw IOException("Native tunnel was stopped or replaced")
            }
        }

        val drainMigrating = AtomicBoolean(false)
        val previousUploadBase = uploadedBytes.get()
        val previousDownloadBase = downloadedBytes.get()
        sessionUploadedBase.set(previousUploadBase)
        sessionDownloadedBase.set(previousDownloadBase)
        try {
            val address = "${activeSession.address()}/${activeSession.prefixLength()}"
            val address6 = activeSession.address6()
            val routing = parseTunnelRouting(activeSession.routing())
                ?: throw PermanentTunnelException("Gateway returned an invalid split-tunnel advertisement")
            val dns = activeSession.dns()
            val mtu = activeSession.mtu()
            val parsedConfig = parseVpnConfiguration(address, address6, dns, mtu.toString(), routing)
            activeBaseVpnConfig = parsedConfig
            configureVpn(parsedConfig, runGeneration, startLegacyReader = false)
            val transport = when (val selected = activeSession.transport()) {
                "h2" -> "multi-lane HTTP/2"
                "h3" -> "HTTP/3 MASQUE"
                "ws" -> "WebSocket"
                else -> throw IOException("Native tunnel selected unknown transport: $selected")
            }
            val details = ConnectionTelemetry(
                transport = transport,
                mtu = mtu,
                automaticMtu = activeSession.automaticMTU(),
                mtuCeiling = activeSession.maximumMTU().takeIf { it > 0 },
                address = if (address6.isEmpty()) address else "$address · $address6",
                dns = dns,
                deliveryMode = when (activeSession.packetDeliveryMode()) {
                    "datagram" -> "datagrams"
                    "capsule" -> "capsules"
                    "framed" -> "framed packets"
                    else -> null
                },
                networkType = selectedNetworkType,
                setupDurationMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - attemptStartedAt),
                appVersion = Portamobile.version(),
                protocolVersion = PacketFraming.VERSION,
                account = parseAccountLimits(activeSession.accountStatus()),
                routing = routing,
            )
            if (!publishConnectionDetails(attemptToken, details.toConnectionDetails())) {
                throw InterruptedException("Native tunnel was replaced")
            }
            val vpnPfd = descriptor.get() ?: throw IOException("VPN output is unavailable")
            activeSession.setFailClosed(failClosed.get())
            activeSession.setPowerSave(powerSaveMode.get())
            onConnected()
            formatConnectedEvents(details).forEach(::logEvent)
            updateConnectionStatus("Connected over $transport", runGeneration)
            val manifestRefresher = manifestRefreshBuilder?.let { buildRefreshJson ->
                val warmStart = manifestCacheWasEmpty
                val activeServer = connectedServerUrl
                val effectiveRefreshJson = buildRefreshJson(activeServer)
                Thread({
                    var firstPass = true
                    while (isRunActive(runGeneration) && attemptActive.get()) {
                        val waitMillis = if (firstPass && warmStart) {
                            15_000L
                        } else {
                            MANIFEST_REFRESH_INTERVAL_MILLIS
                        }
                        firstPass = false
                        try {
                            Thread.sleep(waitMillis)
                        } catch (_: InterruptedException) {
                            break
                        }
                        if (!isRunActive(runGeneration) || !attemptActive.get()) break
                        // Pause background manifest HTTP fetches while screen is off / Doze
                        // so sleeping mobile devices never wake cellular radio every 30 min.
                        if (powerSaveMode.get()) {
                            synchronized(idleMonitorLock) {
                                while (isRunActive(runGeneration) &&
                                    attemptActive.get() &&
                                    powerSaveMode.get()
                                ) {
                                    try {
                                        idleMonitorLock.wait()
                                    } catch (_: InterruptedException) {
                                        return@Thread
                                    }
                                }
                            }
                            if (!isRunActive(runGeneration) || !attemptActive.get()) break
                        }
                        val refreshDialer = Portamobile.newDialer()
                        val migrate = try {
                            // Porta's UID is excluded from the VPN so X.509/OCSP checks do not
                            // loop; bind refresh sockets to the verified physical `network` via
                            // `protector` (which includes active-gateway `/v1/manifest` gossip).
                            val refreshed = refreshDialer.resolveCandidates(effectiveRefreshJson, protector)
                            shouldMigrateDrainingGateway(activeServer, refreshed)
                        } catch (_: Exception) {
                            false
                        } finally {
                            closeDialer(refreshDialer)
                        }
                        if (migrate) {
                            val jitterMillis = java.util.concurrent.ThreadLocalRandom.current()
                                .nextLong(5_000L, 25_001L)
                            try {
                                Thread.sleep(jitterMillis)
                            } catch (_: InterruptedException) {
                                break
                            }
                            if (!isRunActive(runGeneration) || !attemptActive.get()) break
                            logEvent("Active gateway is draining; migrating to a healthy gateway")
                            drainMigrating.set(true)
                            attemptActive.set(false)
                            runCatching { activeSession.close() }
                            break
                        }
                    }
                }, "porta-manifest-refresh").apply {
                    isDaemon = true
                    start()
                }
            }
            val idleStandby = AtomicBoolean(false)
            val idleWatchdog = Thread({
                var lastBytes = -1L
                var idleSinceMs = 0L
                while (isRunActive(runGeneration) && attemptActive.get()) {
                    val lowPower = powerSaveMode.get() && isSmartStandbyEnabled(this)
                    if (!lowPower) {
                        lastBytes = -1L
                        idleSinceMs = 0L
                        synchronized(idleMonitorLock) {
                            if (!isRunActive(runGeneration) || !attemptActive.get()) break
                            if (!powerSaveMode.get() || !isSmartStandbyEnabled(this)) {
                                try {
                                    idleMonitorLock.wait()
                                } catch (_: InterruptedException) {
                                    break
                                }
                            }
                        }
                        continue
                    }
                    val currentBytes = activeSession.stats()?.let { (u, d) -> u + d } ?: lastBytes
                    val nowMs = System.currentTimeMillis()
                    if (lastBytes < 0L || currentBytes != lastBytes) {
                        lastBytes = currentBytes
                        idleSinceMs = nowMs
                    } else if (nowMs - idleSinceMs >= IDLE_STANDBY_TIMEOUT_MILLIS) {
                        logEvent("Screen off & idle for 90s; entering zero-heartbeat power-save standby")
                        idleStandby.set(true)
                        attemptActive.set(false)
                        runCatching { activeSession.close() }
                        break
                    }
                    val remainingMs = (IDLE_STANDBY_TIMEOUT_MILLIS - (nowMs - idleSinceMs))
                        .coerceIn(5_000L, 30_000L)
                    synchronized(idleMonitorLock) {
                        if (!isRunActive(runGeneration) || !attemptActive.get()) break
                        if (powerSaveMode.get() && isSmartStandbyEnabled(this)) {
                            try {
                                idleMonitorLock.wait(remainingMs)
                            } catch (_: InterruptedException) {
                                break
                            }
                        }
                    }
                }
            }, "porta-idle-standby").apply {
                isDaemon = true
                start()
            }
            try {
                try {
                    activeSession.runTun(vpnPfd.fd, currentExcludeDomains)
                } catch (error: Exception) {
                    if (idleStandby.get() && isRunActive(runGeneration)) {
                        throw IdleStandbyRequested()
                    }
                    if (drainMigrating.get() && isRunActive(runGeneration)) {
                        throw DrainMigrationRequested()
                    }
                    throw classifyNativeSessionFailure(error, "Native tunnel stopped")
                }
                if (idleStandby.get() && isRunActive(runGeneration)) {
                    throw IdleStandbyRequested()
                }
                if (drainMigrating.get() && isRunActive(runGeneration)) {
                    throw DrainMigrationRequested()
                }
                if (isRunActive(runGeneration)) throw IOException("Gateway closed the native tunnel")
            } finally {
                attemptActive.set(false)
                activeSession.stats()?.let { (sessionUp, sessionDown) ->
                    uploadedBytes.updateAndGet { cur -> maxOf(cur, previousUploadBase + sessionUp) }
                    downloadedBytes.updateAndGet { cur -> maxOf(cur, previousDownloadBase + sessionDown) }
                }
                idleWatchdog.interrupt()
                synchronized(idleMonitorLock) { idleMonitorLock.notifyAll() }
                manifestRefresher?.interrupt()
            }
        } catch (error: IdleStandbyRequested) {
            if (isRunActive(runGeneration)) throw error
        } catch (error: DrainMigrationRequested) {
            if (isRunActive(runGeneration)) throw error
        } catch (error: Exception) {
            if (drainMigrating.get() && isRunActive(runGeneration)) {
                throw DrainMigrationRequested()
            }
            if (isRunActive(runGeneration)) throw error
        } finally {
            attemptActive.set(false)
            activeBaseVpnConfig = null
            nativeDialer.compareAndSet(dialer, null)
            closeDialer(dialer)
            nativeSession.compareAndSet(activeSession, null)
            try {
                activeSession.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun classifyNativeSessionFailure(error: Exception, context: String): Exception {
        val message = error.message.orEmpty().ifBlank { context }
        return when (nativeFailureKind(message)) {
            NativeFailureKind.PERMANENT -> PermanentTunnelException(message, error)
            NativeFailureKind.RETRYABLE,
            NativeFailureKind.TRANSPORT_UNAVAILABLE,
            NativeFailureKind.INTERCEPTED -> IOException("$context: $message", error)
        }
    }

    private fun configureVpn(
        addressHeader: String?,
        address6: String,
        dnsHeader: String?,
        mtuHeader: String?,
        routing: TunnelRouting,
        runGeneration: Long,
    ) = configureVpn(
        parseVpnConfiguration(addressHeader, address6, dnsHeader, mtuHeader, routing),
        runGeneration,
    )

    private fun parseVpnConfiguration(
        addressHeader: String?,
        address6: String,
        dnsHeader: String?,
        mtuHeader: String?,
        routing: TunnelRouting,
    ): VpnConfiguration {
        val addressParts = addressHeader?.split('/')
        if (addressParts?.size != 2) throw PermanentTunnelException("Gateway returned an invalid lease")
        val prefix = addressParts[1].toIntOrNull()
            ?: throw PermanentTunnelException("Gateway returned an invalid lease prefix")
        val mtu = mtuHeader?.toIntOrNull() ?: 1100
        if (prefix !in 0..32 || mtu !in 576..9000) {
            throw PermanentTunnelException("Gateway returned invalid network parameters")
        }
        if (parseIPv4Address(addressParts[0]) == null) {
            throw PermanentTunnelException("Gateway returned an invalid IPv4 address")
        }
        val dns = dnsHeader.orEmpty().takeIf { routing.usesTunnelDns }.orEmpty()
        if (routing.usesTunnelDns && parseIPv4Address(dns) == null) {
            throw PermanentTunnelException(
                if (routing.isFullTunnel) {
                    "Gateway returned a full-tunnel lease without a valid IPv4 DNS resolver"
                } else {
                    "Gateway advertised split DNS without a resolver"
                },
            )
        }
        if (address6.isNotEmpty() && (parseIPv6Address(address6) == null || mtu < 1280)) {
            throw PermanentTunnelException("Gateway returned an invalid IPv6 address")
        }
        val local = if (currentAllowLan && routing.isFullTunnel) {
            localNetworks(listOfNotNull(parseIPv4Address(addressParts[0]), parseIPv4Address(dns), parseIPv6Address(address6)))
        } else {
            emptyList()
        }
        return VpnConfiguration(
            addressParts[0],
            address6,
            prefix,
            dns,
            mtu,
            routing,
            localAccess = currentAllowLan && routing.isFullTunnel,
            localNetworks = local,
            appMode = currentAppMode,
            apps = currentApps,
        )
    }

    private fun isNetworkMetered(network: Network?): Boolean {
        val target = network ?: return false
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val caps = connectivity.getNetworkCapabilities(target) ?: return false
        return !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
    }

    @Synchronized
    private fun configureVpn(
        configuration: VpnConfiguration,
        runGeneration: Long,
        startLegacyReader: Boolean = true,
    ) {
        if (!isRunActive(runGeneration)) throw InterruptedException("Tunnel generation was replaced")
        if (descriptor.get() != null && vpnConfiguration == configuration && vpnReaderFailure.get() == null) return

        val sourceAddress = parseIPv4Address(configuration.address)
            ?: throw PermanentTunnelException("Gateway returned an invalid IPv4 address")
        val sourceAddress6 = configuration.address6.takeIf { it.isNotEmpty() }?.let {
            parseIPv6Address(it) ?: throw PermanentTunnelException("Gateway returned an invalid IPv6 address")
        }
        val builder = Builder()
            .setSession(currentProfileName ?: "Porta")
            .setMtu(configuration.mtu)
            .addAddress(configuration.address, configuration.prefix)
            .setBlocking(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(isNetworkMetered(selectedNetwork.get()))
        }
        if (sourceAddress6 != null) builder.addAddress(configuration.address6, 128)
        if (configuration.routing.isFullTunnel && (configuration.localAccess || configuration.routing.excludedRoutes.isNotEmpty())) {
            val excluded = buildList {
                if (configuration.localAccess) {
                    addAll(configuration.localNetworks)
                    addAll(LOCAL_DISCOVERY)
                }
                addAll(configuration.routing.excludedRoutes)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                // Android 13+ natively supports negative routes via excludeRoute(IpPrefix),
                // avoiding complement expansion of large China bypass tables.
                builder.addRoute("0.0.0.0", 0)
                if (sourceAddress6 != null) builder.addRoute("::", 0)
                for (prefix in excluded) {
                    if (prefix.isIPv6 && sourceAddress6 == null) continue
                    runCatching {
                        val addr = InetAddress.getByName(prefix.address)
                        builder.excludeRoute(IpPrefix(addr, prefix.prefixLength))
                    }
                }
                if (configuration.dns.isNotBlank()) builder.addRoute(configuration.dns, 32)
            } else {
                routesExcluding(ipv6 = false, excluded).forEach { builder.addRoute(it.address, it.prefixLength) }
                if (configuration.dns.isNotBlank()) builder.addRoute(configuration.dns, 32)
                if (sourceAddress6 != null) {
                    routesExcluding(ipv6 = true, excluded).forEach { builder.addRoute(it.address, it.prefixLength) }
                }
            }
        } else if (configuration.routing.isFullTunnel) {
            builder.addRoute("0.0.0.0", 0)
            // Without an IPv6 address Android blocks IPv6 for a VPN that
            // claims none, so a full tunnel never leaks it.
            if (sourceAddress6 != null) builder.addRoute("::", 0)
        } else {
            // A split tunnel only claims the advertised prefixes; other traffic
            // keeps using the underlying network.
            configuration.routing.routes
                .filter { sourceAddress6 != null || !it.isIPv6 }
                .forEach { builder.addRoute(it.address, it.prefixLength) }
            if (configuration.dns.isNotBlank()) builder.addRoute(configuration.dns, 32)
            if (sourceAddress6 == null) builder.allowFamily(OsConstants.AF_INET6)
        }
        // Platform certificate checks create Java sockets outside the native
        // socket protector, so Porta itself always stays outside the tunnel.
        val rules = appRules(configuration.appMode, configuration.apps, packageName)
        var carried = 0
        for (app in rules.allowed) {
            try {
                builder.addAllowedApplication(app)
                carried++
            } catch (_: PackageManager.NameNotFoundException) {
                logEvent("Skipping $app: the app is not installed")
            }
        }
        if (configuration.appMode == AppMode.ONLY && carried == 0) {
            throw PermanentTunnelException(getString(R.string.no_selected_apps_installed))
        }
        for (app in rules.disallowed) {
            try {
                builder.addDisallowedApplication(app)
            } catch (_: PackageManager.NameNotFoundException) {
                logEvent("Skipping $app: the app is not installed")
            }
        }
        if (configuration.dns.isNotBlank()) builder.addDnsServer(configuration.dns)
        val vpn = builder.establish() ?: throw PermanentTunnelException("Android refused to establish the VPN")
        val previousReader = vpnReader
        vpnReader = null
        val previousVpn = descriptor.getAndSet(vpn)
        vpnConfiguration = configuration
        vpnReaderFailure.set(null)
        failClosed.set(false)
        selectedNetwork.get()?.let { setUnderlyingNetworks(arrayOf(it)) }
        if (!startLegacyReader) {
            // Hot-swap the new TUN fd into an already-running native pump if one exists.
            runCatching { nativeSession.get()?.updateTunFd(vpn.fd) }
        }
        retireVpn(previousVpn, previousReader)
        if (previousReader?.isAlive == true) {
            val error = IOException("Previous VPN packet reader did not stop")
            vpnReaderFailure.set(error)
            throw error
        }
        if (previousVpn != null) outboundPackets.discardForRecovery()
        if (startLegacyReader) {
            startVpnReader(sourceAddress, sourceAddress6)
        }
    }

    private fun startVpnReader(sourceAddress: ByteArray, sourceAddress6: ByteArray?) {
        val readerDescriptor = descriptor.get() ?: return
        vpnReader = Thread({
            try {
                val pollFd = StructPollfd().apply {
                    fd = readerDescriptor.fileDescriptor
                    events = OsConstants.POLLIN.toShort()
                }
                val pollFds = arrayOf(pollFd)
                while (running.get() && descriptor.get() === readerDescriptor && !Thread.currentThread().isInterrupted) {
                    pollFd.revents = 0
                    val ready = try {
                        Os.poll(pollFds, 200)
                    } catch (err: ErrnoException) {
                        if (err.errno == OsConstants.EINTR) continue
                        throw IOException("VPN poll failed", err)
                    }
                    if (!running.get() || descriptor.get() !== readerDescriptor || Thread.currentThread().isInterrupted) {
                        break
                    }
                    if (ready == 0) continue
                    val revents = pollFd.revents.toInt()
                    if ((revents and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL)) != 0) {
                        throw EOFException("VPN packet reader descriptor closed")
                    }
                    while (running.get() && descriptor.get() === readerDescriptor) {
                        val buffer = uplinkPacketPool.acquire()
                        val count = try {
                            Os.read(readerDescriptor.fileDescriptor, buffer, 0, buffer.size)
                        } catch (err: ErrnoException) {
                            uplinkPacketPool.recycle(buffer)
                            if (err.errno == OsConstants.EAGAIN ||
                                err.errno == OsConstants.EINTR
                            ) {
                                break
                            }
                            throw IOException("VPN packet read failed", err)
                        } catch (error: Exception) {
                            uplinkPacketPool.recycle(buffer)
                            throw error
                        }
                        if (count < 0) {
                            uplinkPacketPool.recycle(buffer)
                            throw EOFException("VPN packet reader reached EOF")
                        }
                        if (count == 0) {
                            uplinkPacketPool.recycle(buffer)
                            break
                        }
                        if (descriptor.get() !== readerDescriptor) {
                            uplinkPacketPool.recycle(buffer)
                            break
                        }
                        if (failClosed.get()) {
                            uplinkPacketPool.recycle(buffer)
                            continue
                        }
                        if (!isAssignedIPv4Packet(buffer, count, sourceAddress) &&
                            (sourceAddress6 == null || !isAssignedIPv6Packet(buffer, count, sourceAddress6))
                        ) {
                            uplinkPacketPool.recycle(buffer)
                            continue
                        }
                        val packet = PacketBuffer.pooled(buffer, count, uplinkPacketPool)
                        if (!outboundPackets.offer(packet)) packet.release()
                    }
                }
            } catch (error: Exception) {
                if (!running.get() || descriptor.get() !== readerDescriptor) return@Thread
                vpnReaderFailure.set(error)
                Log.w(TAG, "VPN packet reader stopped")
                closeNativeDialer()
                closeNativeSession()
            }
        }, "porta-vpn-reader").also { it.start() }
    }

    private fun writeTunPacket(fd: FileDescriptor, packet: ByteArray) {
        try {
            Os.write(fd, packet, 0, packet.size)
        } catch (err: ErrnoException) {
            if (err.errno == OsConstants.EAGAIN ||
                err.errno == OsConstants.EINTR
            ) {
                return
            }
            throw IOException("VPN packet write failed", err)
        }
    }

    @Suppress("DEPRECATION")
    private fun underlyingNetwork(): Network? {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        preferredNetwork.getAndSet(null)?.let { network ->
            val capabilities = connectivity.getNetworkCapabilities(network)
            if (capabilities != null &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                return network
            }
        }
        connectivity.activeNetwork?.let { network ->
            val capabilities = connectivity.getNetworkCapabilities(network)
            if (capabilities != null &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                return network
            }
        }
        val candidates = connectivity.allNetworks.mapNotNull { network ->
            val capabilities = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                return@mapNotNull null
            }
            network to capabilities
        }
        return candidates.firstOrNull { (_, capabilities) ->
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }?.first ?: candidates.firstOrNull()?.first
    }

    private fun registerSelectedNetworkCallback(
        network: Network,
        attemptActive: AtomicBoolean,
        runGeneration: Long,
        onInvalidated: (String) -> Unit,
    ): SelectedNetworkCallbacks {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val attemptNetwork = AtomicReference(network)
        val lostDuringMigration = AtomicBoolean(false)
        fun invalidate(reason: String, replacement: Network? = null) {
            invalidateTransportAttempt(
                this,
                attemptActive,
                isCurrentAttempt = {
                    isRunActive(runGeneration) && selectedNetwork.get() == attemptNetwork.get()
                },
                cancel = {
                    replacement?.let(preferredNetwork::set)
                    onInvalidated(reason)
                },
            )
        }
        val defaultCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(available: Network) {
                val activeNetwork = attemptNetwork.get()
                if (available == activeNetwork) return
                val capabilities = connectivity.getNetworkCapabilities(available) ?: return
                if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ) {
                    return
                }
                val activeSession = nativeSession.get()
                if (activeSession != null &&
                    runCatching { activeSession.transport() }.getOrNull() == "h3" &&
                    migratingNetwork.compareAndSet(false, true)
                ) {
                    lostDuringMigration.set(false)
                    Thread({
                        try {
                            if (!isRunActive(runGeneration) || !attemptActive.get()) return@Thread
                            val migrationProtector = Protector { fd ->
                                if (!this@TunnelService.protect(fd)) {
                                    return@Protector "configuration: Android refused to protect migrated socket"
                                }
                                try {
                                    ParcelFileDescriptor.fromFd(fd).use { socket ->
                                        available.bindSocket(socket.fileDescriptor)
                                    }
                                    ""
                                } catch (_: IOException) {
                                    "transport unavailable: could not bind migrated socket"
                                }
                            }
                            runCatching { Portamobile.notifyNetworkChange() }
                            if (activeSession.migrateNetwork(migrationProtector)) {
                                synchronized(this@TunnelService) {
                                    if (isRunActive(runGeneration) && nativeSession.get() === activeSession) {
                                        attemptNetwork.set(available)
                                        selectedNetwork.set(available)
                                        setUnderlyingNetworks(arrayOf(available))
                                    }
                                }
                                lostDuringMigration.set(false)
                                logEvent("Underlying network changed; migrated HTTP/3 session seamlessly")
                                return@Thread
                            }
                            invalidate("Underlying network changed", available)
                        } finally {
                            migratingNetwork.set(false)
                        }
                    }, "porta-quic-migrate").apply {
                        isDaemon = true
                        start()
                    }
                    return
                }
                invalidate("Underlying network changed", available)
            }
        }
        val physicalCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(lost: Network) {
                if (lost == attemptNetwork.get()) {
                    if (migratingNetwork.get()) {
                        // Outgoing network dropped while QUIC migration to the new
                        // network is in flight; let the migration probe decide.
                        lostDuringMigration.set(true)
                        return
                    }
                    invalidate("Underlying network was lost")
                }
            }
        }
        connectivity.registerDefaultNetworkCallback(defaultCallback)
        try {
            connectivity.registerNetworkCallback(
                NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(),
                physicalCallback,
            )
        } catch (error: Exception) {
            connectivity.unregisterNetworkCallback(defaultCallback)
            throw error
        }
        return SelectedNetworkCallbacks(defaultCallback, physicalCallback)
    }

    private fun unregisterNetworkCallback(callbacks: SelectedNetworkCallbacks) {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        for (callback in listOf(callbacks.defaultCallback, callbacks.physicalCallback)) {
            try {
                connectivity.unregisterNetworkCallback(callback)
            } catch (_: IllegalArgumentException) {
            }
        }
    }

    private fun cancelCurrentTransportAttempt() {
        closeNativeDialer()
        closeNativeSession()
    }

    private fun waitForRetry(reason: String, delayMillis: Long, runGeneration: Long): Boolean {
        val seconds = (delayMillis + 999L) / 1_000L
        synchronized(this) {
            if (!isRunActive(runGeneration)) return false
            logEvent("$reason; retrying in ${seconds}s")
            sendStatus("$reason; retrying in ${seconds}s")
            updateNotification("Reconnecting in ${seconds}s")
        }
        return try {
            Thread.sleep(delayMillis)
            isRunActive(runGeneration)
        } catch (_: InterruptedException) {
            isRunActive(runGeneration)
        }
    }

    private fun isRunActive(runGeneration: Long): Boolean =
        running.get() && generation.get() == runGeneration

    @Synchronized
    private fun updateConnectionStatus(value: String, runGeneration: Long) {
        if (!isRunActive(runGeneration)) return
        sendStatus(value)
        updateNotification(value)
    }

    @Synchronized
    private fun stopTunnel(message: String) {
        if (!running.getAndSet(false) && descriptor.get() == null) return
        generation.incrementAndGet()
        wakeIdleStandby()
        synchronized(idleMonitorLock) { idleMonitorLock.notifyAll() }
        closeNativeDialer()
        closeNativeSession()
        worker?.interrupt()
        stopStatsWorker()
        closeVpn()
        selectedNetwork.set(null)
        preferredNetwork.set(null)
        lastConnectedEndpoint.set(null)
        standbyFastWake.set(false)
        currentProfileId = null
        currentProfileName = null
        currentConnectedServer = ""
        currentSessionId = NO_SESSION
        currentSnapshot = TrafficSnapshot(
            totalDownloadedBytes = downloadedBytes.get(),
            totalUploadedBytes = uploadedBytes.get(),
        )
        resetConnectionDetailsState()
        logEvent(message)
        sendStatus(message)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    @Synchronized
    private fun holdVpnAfterTerminalFailure(runGeneration: Long, message: String): Boolean {
        if (!isRunActive(runGeneration) || descriptor.get() == null) return false
        closeNativeDialer()
        closeNativeSession()
        failClosed.set(true)
        outboundPackets.clear()
        selectedNetwork.set(null)
        preferredNetwork.set(null)
        worker = null
        sendStatus(message)
        updateNotification("Connection blocked")
        return true
    }

    @Synchronized
    private fun finishTunnel(runGeneration: Long, startId: Int, message: String) {
        if (generation.get() != runGeneration) return
        running.set(false)
        closeNativeDialer()
        closeNativeSession()
        stopStatsWorker()
        closeVpn()
        selectedNetwork.set(null)
        preferredNetwork.set(null)
        lastConnectedEndpoint.set(null)
        standbyFastWake.set(false)
        worker = null
        currentProfileId = null
        currentProfileName = null
        currentConnectedServer = ""
        currentSessionId = NO_SESSION
        currentSnapshot = TrafficSnapshot(
            totalDownloadedBytes = downloadedBytes.get(),
            totalUploadedBytes = uploadedBytes.get(),
        )
        resetConnectionDetailsState()
        logEvent(message)
        sendStatus(message)
        stopForeground(STOP_FOREGROUND_REMOVE)
        val effectiveStartId = if (latestStartId >= startId) latestStartId else startId
        stopSelfResult(effectiveStartId)
    }

    private fun buildEffectiveExcludeRoutes(
        network: Network,
        runGeneration: Long,
        attemptActive: AtomicBoolean,
    ): List<String> {
        val out = LinkedHashSet<String>(currentExcludeRoutes)
        val domains = currentExcludeDomains.take(64)
        if (domains.isEmpty() || !isRunActive(runGeneration) || !attemptActive.get()) {
            return out.toList()
        }
        val latch = java.util.concurrent.CountDownLatch(domains.size)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(domains.size.coerceAtMost(8))
        val resolvedLock = Any()
        try {
            for (domain in domains) {
                pool.execute {
                    try {
                        if (!isRunActive(runGeneration) || !attemptActive.get()) return@execute
                        val resolved = runCatching { network.getAllByName(domain) }.getOrNull() ?: return@execute
                        val prefixes = mutableListOf<String>()
                        for (addr in resolved) {
                            if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isMulticastAddress || addr.isLinkLocalAddress) {
                                continue
                            }
                            val host = addr.hostAddress?.substringBefore('%') ?: continue
                            val prefix = if (host.contains(':')) "$host/128" else "$host/32"
                            if (isExcludedPrefix(prefix)) {
                                prefixes.add(prefix)
                            }
                        }
                        if (prefixes.isNotEmpty()) {
                            synchronized(resolvedLock) { out.addAll(prefixes) }
                        }
                    } finally {
                        latch.countDown()
                    }
                }
            }
            val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (latch.count > 0 && isRunActive(runGeneration) && attemptActive.get()) {
                val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
                if (remainingMs <= 0L) break
                try {
                    if (latch.await(remainingMs.coerceAtMost(50L), TimeUnit.MILLISECONDS)) {
                        break
                    }
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        } finally {
            pool.shutdownNow()
        }
        return synchronized(resolvedLock) { out.toList() }
    }

    private fun closeVpn() {
        val reader = vpnReader
        vpnReader = null
        val vpn = descriptor.getAndSet(null)
        retireVpn(vpn, reader)
        vpnConfiguration = null
        vpnReaderFailure.set(null)
        failClosed.set(false)
        outboundPackets.clear()
    }

    private fun retireVpn(vpn: ParcelFileDescriptor?, reader: Thread?) {
        try { vpn?.close() } catch (_: Exception) {}
        reader?.interrupt()
        if (reader != null && reader !== Thread.currentThread()) {
            try {
                reader.join(VPN_READER_STOP_TIMEOUT_MILLIS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun closeNativeSession() {
        val session = nativeSession.getAndSet(null) ?: return
        try {
            session.close()
        } catch (_: Exception) {
        }
    }

    private fun closeNativeDialer() {
        nativeDialer.getAndSet(null)?.let(::closeDialer)
    }

    private fun closeDialer(dialer: Dialer) {
        try {
            dialer.close()
        } catch (_: Exception) {
        }
    }

    private fun sendStatus(value: String) {
        currentStatus = value
        sendBroadcast(
            Intent(ACTION_STATUS)
                .setPackage(packageName)
                .putExtra(EXTRA_STATUS, value)
                .putExtra(EXTRA_PROFILE_ID, currentProfileId)
                .putExtra(EXTRA_SESSION_ID, currentSessionId),
            STATUS_PERMISSION,
        )
        PortaTileService.requestRefresh(this)
        PortaWidgetProvider.requestRefresh(this)
    }

    private fun startStats(runGeneration: Long) {
        stopStatsWorker()
        statsWorker = Thread({
            var previousDownload = 0L
            var previousUpload = 0L
            var previousTime = System.nanoTime()
            var lastDynamicVersion = 0L
            var directPeers = ""
            var tickCount = 0L
            while (isRunActive(runGeneration)) {
                val uiVisible = uiStatsActive.get() && !powerSaveMode.get()
                val hasDynamicDomains = currentExcludeDomains.isNotEmpty()
                if (!uiVisible) {
                    // Event-driven standby: zero 1-second CPU wakeups and zero Binder
                    // ACTION_STATS broadcasts while the app is backgrounded or screen-off.
                    synchronized(statsWaitLock) {
                        if (!isRunActive(runGeneration)) break
                        if (!uiStatsActive.get() || powerSaveMode.get()) {
                            try {
                                if (hasDynamicDomains) {
                                    statsWaitLock.wait(STANDBY_DYNAMIC_POLL_MILLIS)
                                } else {
                                    statsWaitLock.wait()
                                }
                            } catch (_: InterruptedException) {
                                break
                            }
                        }
                    }
                    if (!isRunActive(runGeneration)) break
                    if (!uiStatsActive.get() || powerSaveMode.get()) {
                        if (hasDynamicDomains) {
                            val active = nativeSession.get()
                            if (active != null) {
                                val polled = active.pollDynamicExcludes(lastDynamicVersion)
                                if (polled != null) {
                                    lastDynamicVersion = polled.first
                                    applyDynamicDomainExcludes(polled.second, runGeneration)
                                }
                            }
                        }
                        continue
                    }
                    // Resuming foreground stats: reset rate baseline to avoid stale delta spike.
                    val active = nativeSession.get()
                    active?.stats()?.let { (sessionUp, sessionDown) ->
                        val upBase = sessionUploadedBase.get()
                        val downBase = sessionDownloadedBase.get()
                        uploadedBytes.updateAndGet { cur -> maxOf(cur, upBase + sessionUp) }
                        downloadedBytes.updateAndGet { cur -> maxOf(cur, downBase + sessionDown) }
                    }
                    previousDownload = downloadedBytes.get()
                    previousUpload = uploadedBytes.get()
                    previousTime = System.nanoTime()
                }
                try {
                    Thread.sleep(STATS_INTERVAL_MILLIS)
                } catch (_: InterruptedException) {
                    break
                }
                if (!isRunActive(runGeneration)) break
                if (!uiStatsActive.get() || powerSaveMode.get()) continue
                tickCount++
                val active = nativeSession.get()
                if (active != null) {
                    active.stats()?.let { (sessionUp, sessionDown) ->
                        val upBase = sessionUploadedBase.get()
                        val downBase = sessionDownloadedBase.get()
                        uploadedBytes.updateAndGet { cur -> maxOf(cur, upBase + sessionUp) }
                        downloadedBytes.updateAndGet { cur -> maxOf(cur, downBase + sessionDown) }
                    }
                    if (hasDynamicDomains && tickCount % 2L == 0L) {
                        val polled = active.pollDynamicExcludes(lastDynamicVersion)
                        if (polled != null) {
                            lastDynamicVersion = polled.first
                            applyDynamicDomainExcludes(polled.second, runGeneration)
                        }
                    }
                    if (tickCount % 5L == 0L) {
                        val peersNow = runCatching { active.directPeers() }.getOrDefault("")
                        if (peersNow != directPeers) {
                            directPeers = peersNow
                            logEvent(
                                if (peersNow.isEmpty()) "Direct paths: none; peers are reached through the gateway"
                                else "Direct paths: ${peersNow.replace(",", ", ")}",
                            )
                        }
                    }
                }
                val now = System.nanoTime()
                val download = downloadedBytes.get()
                val upload = uploadedBytes.get()
                val elapsedNanos = (now - previousTime).coerceAtLeast(1L)
                val snapshot = TrafficSnapshot(
                    downloadBytesPerSecond = ((download - previousDownload) * NANOS_PER_SECOND / elapsedNanos).coerceAtLeast(0L),
                    uploadBytesPerSecond = ((upload - previousUpload) * NANOS_PER_SECOND / elapsedNanos).coerceAtLeast(0L),
                    totalDownloadedBytes = download,
                    totalUploadedBytes = upload,
                )
                previousDownload = download
                previousUpload = upload
                previousTime = now
                if (!isRunActive(runGeneration)) break
                currentSnapshot = snapshot
                sendBroadcast(
                    Intent(ACTION_STATS)
                        .setPackage(packageName)
                        .putExtra(EXTRA_PROFILE_ID, currentProfileId)
                        .putExtra(EXTRA_SESSION_ID, runGeneration)
                        .putExtra(EXTRA_DOWNLOAD_BPS, snapshot.downloadBytesPerSecond)
                        .putExtra(EXTRA_UPLOAD_BPS, snapshot.uploadBytesPerSecond)
                        .putExtra(EXTRA_TOTAL_DOWNLOAD, snapshot.totalDownloadedBytes)
                        .putExtra(EXTRA_TOTAL_UPLOAD, snapshot.totalUploadedBytes),
                    STATUS_PERMISSION,
                )
            }
        }, "porta-traffic-stats").also { it.start() }
    }

    private fun applyDynamicDomainExcludes(dynamicCidrs: List<String>, runGeneration: Long) {
        val base = activeBaseVpnConfig ?: return
        if (!base.routing.isFullTunnel) return
        val extra = dynamicCidrs.mapNotNull(::parseRoutePrefix)
        val mergedExcluded = (base.routing.excludedRoutes + extra).distinct()
        val updated = base.copy(
            routing = base.routing.copy(excludedRoutes = mergedExcluded),
        )
        runCatching { configureVpn(updated, runGeneration, startLegacyReader = false) }
            .onFailure { err ->
                logEvent("Dynamic domain route refresh skipped: ${err.message.orEmpty()}")
            }
    }

    private fun stopStatsWorker() {
        val stats = statsWorker
        statsWorker = null
        stats?.interrupt()
        wakeStatsWorker()
        if (stats != null && stats !== Thread.currentThread()) {
            try {
                stats.join(STATS_STOP_TIMEOUT_MILLIS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }

        }
    }

    private fun logEvent(message: String) {
        Log.i(TAG, message)
        ClientLogStore(this).add(message)
    }

    private fun safeErrorMessage(error: Exception, token: String): String =
        diagnosticFailureDetail(error, token)

    private fun networkType(network: Network): String? {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return null
        return when {
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_USB) -> "USB"
            else -> null
        }
    }

    private fun notification(text: String): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val disconnect = PendingIntent.getService(
            this,
            1,
            Intent(this, TunnelService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val fastest = PendingIntent.getService(
            this,
            2,
            Intent(this, TunnelService::class.java).setAction(ACTION_SWITCH_FASTEST),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(currentProfileName ?: "Porta")
            .setContentText(localizedNotificationText(text))
            .setSmallIcon(R.drawable.ic_porta_status)
            .setOngoing(true)
            .setContentIntent(openApp)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_porta),
                    getString(R.string.notification_disconnect),
                    disconnect,
                ).build(),
            )
        if (currentManifestUrls.isNotEmpty() || currentRelays.isNotEmpty() || running.get()) {
            builder.addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_porta_status),
                    getString(R.string.notification_switch_fastest),
                    fastest,
                ).build(),
            )
        }
        return builder.build()
    }

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(text))
    }

    private fun createNotificationChannel() {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    private fun localizedNotificationText(value: String): String = when {
        value == "Connecting" -> getString(R.string.connecting)
        value == "Disconnected" -> getString(R.string.disconnected)
        value == "Connection blocked" -> getString(R.string.connection_blocked)
        value == "VPN permission revoked" -> getString(R.string.notification_permission_revoked)
        value.startsWith("Reconnecting in ") -> {
            val seconds = value.substringAfter("Reconnecting in ").substringBefore("s").toLongOrNull()
            if (seconds == null) getString(R.string.profile_reconnecting)
            else getString(R.string.reconnecting, seconds)
        }
        value.contains("HTTP/3") ->
            getString(R.string.notification_connected_transport, "HTTP/3")
        value.contains("HTTP/2") ->
            getString(R.string.notification_connected_transport, "HTTP/2")
        value.contains("WebSocket") ->
            getString(R.string.notification_connected_transport, "WebSocket")
        value.startsWith("Connected") ->
            getString(R.string.notification_connected)
        else -> value
    }

    private fun waitInIdleStandby(runGeneration: Long) {
        val tunPfd = descriptor.get() ?: return
        val cfg = vpnConfiguration
        val assignedV4 = cfg?.let { parseIPv4Address(it.address) }
        val assignedV6 = cfg?.address6?.takeIf { it.isNotEmpty() }?.let(::parseIPv6Address)
        updateConnectionStatus("Connected (Power Save)", runGeneration)
        val pipe = try {
            Os.pipe()
        } catch (_: ErrnoException) {
            return
        }
        val readPipe = pipe[0]
        val writePipe = pipe[1]
        synchronized(standbyPipeLock) {
            standbyWakeWriteFd = writePipe
        }
        val scratch = ByteArray(MAX_VPN_PACKET_SIZE)
        try {
            val pollFds = arrayOf(
                StructPollfd().apply {
                    fd = tunPfd.fileDescriptor
                    events = OsConstants.POLLIN.toShort()
                },
                StructPollfd().apply {
                    fd = readPipe
                    events = OsConstants.POLLIN.toShort()
                },
            )
            while (isRunActive(runGeneration) &&
                powerSaveMode.get() &&
                isSmartStandbyEnabled(this) &&
                descriptor.get() === tunPfd
            ) {
                pollFds[0].revents = 0
                pollFds[1].revents = 0
                val ready = try {
                    // Infinite kernel wait (-1): literally 0 CPU/radio wakeups while idle.
                    Os.poll(pollFds, -1)
                } catch (err: ErrnoException) {
                    if (err.errno == OsConstants.EINTR) continue
                    break
                }
                if (ready <= 0) continue
                if (pollFds[1].revents.toInt() != 0) {
                    // Woken explicitly by screen-on, disconnect, or preference toggle.
                    logEvent("Waking tunnel from power-save standby")
                    break
                }
                val tunEvents = pollFds[0].revents.toInt()
                if ((tunEvents and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL)) != 0) {
                    break
                }
                if ((tunEvents and OsConstants.POLLIN) != 0) {
                    var shouldWake = false
                    while (isRunActive(runGeneration) && descriptor.get() === tunPfd) {
                        val count = try {
                            Os.read(tunPfd.fileDescriptor, scratch, 0, scratch.size)
                        } catch (err: ErrnoException) {
                            if (err.errno == OsConstants.EAGAIN || err.errno == OsConstants.EINTR) break
                            shouldWake = true
                            break
                        }
                        if (count <= 0) break
                        if (isWakeWorthyUnicastPacket(scratch, count, assignedV4, assignedV6)) {
                            shouldWake = true
                            break
                        }
                    }
                    if (shouldWake) {
                        logEvent("Outbound app traffic detected; resuming tunnel from power-save standby")
                        break
                    }
                }
            }
        } finally {
            synchronized(standbyPipeLock) {
                if (standbyWakeWriteFd === writePipe) {
                    standbyWakeWriteFd = null
                }
                runCatching { Os.close(writePipe) }
            }
            runCatching { Os.close(readPipe) }
        }
    }

    private fun isWakeWorthyUnicastPacket(
        packet: ByteArray,
        length: Int,
        assignedV4: ByteArray?,
        assignedV6: ByteArray?,
    ): Boolean {
        if (length < 20) return false
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version == 4) {
            if (assignedV4 != null && !isAssignedIPv4Packet(packet, length, assignedV4)) {
                return false
            }
            val dst0 = packet[16].toInt() and 0xFF
            // Ignore multicast (224.0.0.0/4), broadcast (255.x), loopback (127.x), 0.x.
            if (dst0 == 0 || dst0 == 127 || dst0 >= 224) return false
            return true
        }
        if (version == 6 && length >= 40) {
            if (assignedV6 != null && !isAssignedIPv6Packet(packet, length, assignedV6)) {
                return false
            }
            val dst0 = packet[24].toInt() and 0xFF
            val dst1 = packet[25].toInt() and 0xFF
            // Ignore IPv6 multicast (ff00::/8) and link-local (fe80::/10).
            if (dst0 == 0xFF || (dst0 == 0xFE && (dst1 and 0xC0) == 0x80)) return false
            return true
        }
        return false
    }

    companion object {
        const val ACTION_START = "dev.porta.android.START"
        const val ACTION_STOP = "dev.porta.android.STOP"
        const val ACTION_SWITCH_FASTEST = "dev.porta.android.SWITCH_FASTEST"
        const val ACTION_WAKE_STANDBY = "dev.porta.android.WAKE_STANDBY"
        const val ACTION_STATUS = "dev.porta.android.STATUS"
        const val ACTION_STATS = "dev.porta.android.STATS"
        private const val POWER_PREFERENCES = "porta-power-prefs"
        private const val KEY_SMART_STANDBY = "smart_standby_enabled"
        private const val IDLE_STANDBY_TIMEOUT_MILLIS = 90_000L

        internal fun isSmartStandbyEnabled(context: Context): Boolean =
            context.getSharedPreferences(POWER_PREFERENCES, MODE_PRIVATE)
                .getBoolean(KEY_SMART_STANDBY, true)

        internal fun setSmartStandbyEnabled(context: Context, enabled: Boolean) {
            context.getSharedPreferences(POWER_PREFERENCES, MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_SMART_STANDBY, enabled)
                .apply()
            if (!enabled && isRunning()) {
                runCatching {
                    context.startService(
                        Intent(context, TunnelService::class.java).setAction(ACTION_WAKE_STANDBY),
                    )
                }
            }
        }
        const val EXTRA_SERVER = "server"
        const val EXTRA_BACKUP_SERVERS = "backupServers"
        const val EXTRA_ALLOW_LAN = "allowLan"
        const val EXTRA_APP_MODE = "appMode"
        const val EXTRA_APPS = "apps"
        const val EXTRA_RELAY = "relay"
        const val EXTRA_RELAYS = "relays"
        const val EXTRA_MANIFEST_URLS = "manifestUrls"
        const val EXTRA_MANIFEST_KEY = "manifestKey"
        const val EXTRA_MANIFEST_SECRET = "manifestSecret"
        const val EXTRA_DOH_URLS = "dohUrls"
        const val EXTRA_TRANSPORT = "transport"
        const val EXTRA_WS_PATH = "wsPath"
        const val EXTRA_TLS_SNI = "tlsSni"
        const val EXTRA_THUMBPRINT = "thumbprint"
        const val EXTRA_BYPASS_CHINA = "bypassChina"
        const val EXTRA_EXCLUDE_ROUTES = "excludeRoutes"
        const val EXTRA_EXCLUDE_DOMAINS = "excludeDomains"
        const val EXTRA_EVASION = "evasion"
        const val EXTRA_TLS_ECH = "tlsEch"
        const val EXTRA_ECH_CONFIG = "echConfig"
        private const val ATTESTATION_PREFERENCES = "porta-attestation"
        private const val MANIFEST_REFRESH_INTERVAL_MILLIS = 30L * 60L * 1000L
        private const val STANDBY_DYNAMIC_POLL_MILLIS = 15_000L
        private val uiStatsActive = AtomicBoolean(false)
        private val statsWaitLock = Object()

        internal fun setUiStatsActive(active: Boolean) {
            if (uiStatsActive.getAndSet(active) != active) {
                wakeStatsWorker()
            }
        }

        private fun wakeStatsWorker() {
            synchronized(statsWaitLock) {
                statsWaitLock.notifyAll()
            }
        }

        /** Multicast and broadcast that local discovery (mDNS, SSDP) uses. */
        private val LOCAL_DISCOVERY = listOf(
            RoutePrefix("224.0.0.0", 4),
            RoutePrefix("255.255.255.255", 32),
            RoutePrefix("fe80::", 10),
            RoutePrefix("ff00::", 8),
        )

        /** Starts [profile]; the app and the boot receiver share it. */
        internal fun startIntent(context: Context, profile: VpnProfile): Intent =
            Intent(context, TunnelService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_PROFILE_ID, profile.id)
                .putExtra(EXTRA_PROFILE_NAME, profile.name)
                .putExtra(EXTRA_SERVER, profile.server)
                .putExtra(EXTRA_BACKUP_SERVERS, profile.backupServers.toTypedArray())
                .putExtra(EXTRA_TOKEN, profile.token)
                .putExtra(EXTRA_ALLOW_LAN, profile.allowLan)
                .putExtra(EXTRA_APP_MODE, profile.appMode.code)
                .putExtra(EXTRA_APPS, profile.apps.toTypedArray())
                .putExtra(EXTRA_RELAY, profile.relay)
                .putExtra(EXTRA_RELAYS, profile.relays.toTypedArray())
                .putExtra(EXTRA_MANIFEST_URLS, profile.manifestUrls.toTypedArray())
                .putExtra(EXTRA_MANIFEST_KEY, profile.manifestKey)
                .putExtra(EXTRA_MANIFEST_SECRET, profile.manifestSecret)
                .putExtra(EXTRA_DOH_URLS, profile.dohUrls.toTypedArray())
                .putExtra(EXTRA_TRANSPORT, profile.transport)
                .putExtra(EXTRA_WS_PATH, profile.wsPath)
                .putExtra(EXTRA_TLS_SNI, profile.tlsSni)
                .putExtra(EXTRA_THUMBPRINT, profile.thumbprint)
                .putExtra(EXTRA_BYPASS_CHINA, profile.bypassChina)
                .putExtra(EXTRA_EXCLUDE_ROUTES, profile.excludeRoutes.toTypedArray())
                .putExtra(EXTRA_EXCLUDE_DOMAINS, profile.excludeDomains.toTypedArray())
                .putExtra(EXTRA_EVASION, profile.evasion)
                .putExtra(EXTRA_TLS_ECH, profile.tlsEch)
                .putExtra(EXTRA_ECH_CONFIG, profile.echConfig)
        const val EXTRA_TOKEN = "token"
        const val EXTRA_PROFILE_ID = "profile_id"
        const val EXTRA_PROFILE_NAME = "profile_name"
        const val EXTRA_SESSION_ID = "session_id"
        const val EXTRA_STATUS = "status"
        const val EXTRA_DOWNLOAD_BPS = "download_bps"
        const val EXTRA_UPLOAD_BPS = "upload_bps"
        const val EXTRA_TOTAL_DOWNLOAD = "total_download"
        const val EXTRA_TOTAL_UPLOAD = "total_upload"
        @Volatile private var currentStatus = "Disconnected"
        @Volatile private var currentProfileId: String? = null
        @Volatile private var currentProfileName: String? = null
        @Volatile private var currentConnectedServer = ""
        @Volatile private var currentAllowLan = false
        @Volatile private var currentAppMode = AppMode.ALL
        @Volatile private var currentApps = emptyList<String>()
        @Volatile private var currentRelay = ""
        @Volatile private var currentRelays = emptyList<String>()
        @Volatile private var currentManifestUrls = emptyList<String>()
        @Volatile private var currentManifestKey = ""
        @Volatile private var currentManifestSecret = ""
        @Volatile private var currentDohUrls = emptyList<String>()
        @Volatile private var currentTransport = "auto"
        @Volatile private var currentWsPath = ""
        @Volatile private var currentTlsSni = ""
        @Volatile private var currentThumbprint = ""
        @Volatile private var currentBypassChina = false
        @Volatile private var currentExcludeRoutes = emptyList<String>()
        @Volatile private var currentExcludeDomains = emptyList<String>()
        @Volatile private var currentEvasion = ""
        @Volatile private var currentTlsEch = ""
        @Volatile private var currentEchConfig = ""
        @Volatile private var currentSessionId = NO_SESSION
        @Volatile private var currentSnapshot = TrafficSnapshot()
        private val nextSessionId = AtomicLong()
        private const val CHANNEL_ID = "porta-vpn"
        private const val NOTIFICATION_ID = 1201
        private const val TAG = "Porta"
        private const val STABLE_CONNECTION_MILLIS = 30_000L
        private const val VPN_READER_STOP_TIMEOUT_MILLIS = 2_000L
        private const val NATIVE_SENDER_STOP_TIMEOUT_MILLIS = 2_000L
        private val DIRECT_PEERS_CHECK_NANOS = TimeUnit.SECONDS.toNanos(2)
        private const val STATS_INTERVAL_MILLIS = 1_000L
        private const val STATS_STOP_TIMEOUT_MILLIS = 2_000L
        private const val NANOS_PER_SECOND = 1_000_000_000L
        private const val NO_SESSION = 0L
        private const val MAX_VPN_PACKET_SIZE = 9_000
        private const val STATUS_PERMISSION = "dev.porta.android.permission.STATUS"

        fun currentStatus(): String = currentStatus
        fun isRunning(): Boolean = currentSessionId != NO_SESSION
        fun currentProfileId(): String? = currentProfileId
        fun currentConnectedServer(): String = currentConnectedServer
        internal fun currentSessionId(): Long = currentSessionId
        internal fun currentTrafficSnapshot(): TrafficSnapshot = currentSnapshot
    }

    private data class VpnConfiguration(
        val address: String,
        /** Empty without IPv6. */
        val address6: String,
        val prefix: Int,
        val dns: String,
        val mtu: Int,
        val routing: TunnelRouting,
        /** Full tunnel that keeps the local network reachable. */
        val localAccess: Boolean = false,
        /** The local networks routed around the tunnel. */
        val localNetworks: List<RoutePrefix> = emptyList(),
        val appMode: AppMode = AppMode.ALL,
        val apps: List<String> = emptyList(),
    )

    /**
     * Private networks the device is attached to outside the VPN, without
     * the tunnel's own addresses [keep].
     */
    @Suppress("DEPRECATION")
    private fun localNetworks(keep: List<ByteArray>): List<RoutePrefix> {
        val manager = getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        return manager.allNetworks.flatMap { network ->
            val capabilities = manager.getNetworkCapabilities(network)
            if (capabilities == null || capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return@flatMap emptyList()
            }
            manager.getLinkProperties(network)?.linkAddresses.orEmpty().mapNotNull { link ->
                localNetworkPrefix(link.address.address, link.prefixLength, keep)
            }
        }.distinct().sortedBy { it.toString() }
    }

    private data class SelectedNetworkCallbacks(
        val defaultCallback: ConnectivityManager.NetworkCallback,
        val physicalCallback: ConnectivityManager.NetworkCallback,
    )

    private class PermanentTunnelException(
        message: String,
        cause: Throwable? = null,
    ) : Exception(message, cause)

    private class DrainMigrationRequested : Exception("Active gateway is draining")

    private class IdleStandbyRequested : Exception("Entering zero-heartbeat power-save standby")
}

internal data class TrafficSnapshot(
    val downloadBytesPerSecond: Long = 0,
    val uploadBytesPerSecond: Long = 0,
    val totalDownloadedBytes: Long = 0,
    val totalUploadedBytes: Long = 0,
)

internal fun selectAlwaysOnProfile(
    profiles: List<VpnProfile>,
    selectedId: String?,
): VpnProfile? {
    val valid = profiles.filter { it.hasEndpointOrManifest() && isValidToken(it.token) }
    if (valid.isEmpty()) return null
    return valid.firstOrNull { it.id == selectedId } ?: valid.first()
}

internal fun selectRestartProfile(
    profiles: List<VpnProfile>,
    lastActiveId: String?,
    selectedId: String?,
    isStickyRestart: Boolean,
): VpnProfile? {
    val valid = profiles.filter { it.hasEndpointOrManifest() && isValidToken(it.token) }
    if (valid.isEmpty()) return null
    if (isStickyRestart && !lastActiveId.isNullOrBlank()) {
        valid.firstOrNull { it.id == lastActiveId }?.let { return it }
    }
    return selectAlwaysOnProfile(valid, selectedId)
}

internal fun gatewayHost(server: String): String? = try {
    URI(server).host?.removePrefix("[")?.removeSuffix("]")?.takeIf { it.isNotBlank() }
} catch (_: Exception) {
    null
}

/** The gateway's HTTPS port. */
internal fun gatewayPort(server: String): Int = try {
    URI(server).port.takeIf { it > 0 } ?: 443
} catch (_: Exception) {
    443
}

internal fun parseIPv4Address(value: String): ByteArray? {
    val parts = value.split('.')
    if (parts.size != 4) return null
    val result = ByteArray(4)
    for (index in parts.indices) {
        val part = parts[index]
        if (part.isEmpty() || part.length > 3 || part.any { it !in '0'..'9' } ||
            (part.length > 1 && part[0] == '0')
        ) return null
        val octet = part.toIntOrNull() ?: return null
        if (octet !in 0..255) return null
        result[index] = octet.toByte()
    }
    return result
}

/** Parses a numeric IPv6 address without zone or embedded IPv4. */
internal fun parseIPv6Address(value: String): ByteArray? {
    if (value.isEmpty() || value.length > 39 ||
        value.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' && it != ':' }
    ) return null
    val halves = value.split("::")
    if (halves.size > 2) return null
    fun groups(part: String): List<Int>? {
        if (part.isEmpty()) return emptyList()
        return part.split(':').map { group ->
            if (group.isEmpty() || group.length > 4) return null
            group.toInt(16)
        }
    }
    val head = groups(halves[0]) ?: return null
    val tail = if (halves.size == 2) groups(halves[1]) ?: return null else emptyList()
    val count = head.size + tail.size
    if ((halves.size == 1 && count != 8) || (halves.size == 2 && count > 7)) return null
    val words = head + List(8 - count) { 0 } + tail
    val result = ByteArray(16)
    for (index in words.indices) {
        result[index * 2] = (words[index] shr 8).toByte()
        result[index * 2 + 1] = words[index].toByte()
    }
    return result
}

internal fun isAssignedIPv6Packet(packet: ByteArray, length: Int, sourceAddress: ByteArray): Boolean {
    if (length < 40 || length > packet.size || sourceAddress.size != 16 ||
        (packet[0].toInt() ushr 4) != 6
    ) return false
    val payloadLength = ((packet[4].toInt() and 0xff) shl 8) or (packet[5].toInt() and 0xff)
    if (payloadLength + 40 != length) return false
    for (index in sourceAddress.indices) {
        if (packet[8 + index] != sourceAddress[index]) return false
    }
    return true
}

internal fun isAssignedIPv4Packet(packet: ByteArray, length: Int, sourceAddress: ByteArray): Boolean {
    if (length < 20 || length > packet.size || sourceAddress.size != 4 ||
        (packet[0].toInt() ushr 4) != 4
    ) return false
    val headerLength = (packet[0].toInt() and 0x0f) * 4
    val totalLength = ((packet[2].toInt() and 0xff) shl 8) or (packet[3].toInt() and 0xff)
    if (headerLength < 20 || headerLength > length || totalLength != length) return false
    for (index in sourceAddress.indices) {
        if (packet[12 + index] != sourceAddress[index]) return false
    }
    return true
}

/**
 * Inserts `<activeServer>/v1/manifest` into `manifestSources` right before any
 * `inline:` cold-boot seeds so periodic in-tunnel refreshes can discover live
 * P-256-signed updates and `weight = 0` drain signals directly from the
 * connected gateway even when external CDN mirrors are unreachable.
 */
private fun normalizedHttpsOrigin(raw: String): String? {
    val trimmed = raw.trim()
    if (!trimmed.startsWith("https://", ignoreCase = true)) return null
    val parsedUri = runCatching { URI(trimmed) }.getOrNull() ?: return null
    if (!parsedUri.scheme.equals("https", ignoreCase = true)) return null
    val host = parsedUri.host?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
    val portSuffix = if (parsedUri.port > 0 && parsedUri.port != 443) ":${parsedUri.port}" else ""
    return "https://$host$portSuffix"
}

internal fun manifestSourcesWithActiveGatewayGossip(
    sources: List<String>,
    activeServer: String,
): List<String> {
    val activeOrigin = normalizedHttpsOrigin(activeServer) ?: return sources
    if (sources.any { normalizedHttpsOrigin(it) == activeOrigin }) {
        return sources
    }
    val gossip = "$activeOrigin/v1/manifest"
    val merged = ArrayList<String>(sources.size + 1)
    var inserted = false
    for (src in sources) {
        if (!inserted && src.trim().startsWith("inline:", ignoreCase = true)) {
            merged += gossip
            inserted = true
        }
        merged += src
    }
    if (!inserted) {
        merged += gossip
    }
    return merged
}

