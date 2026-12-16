package dev.porta.android

import android.app.Activity
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.PowerManager
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONArray
import org.json.JSONObject
import portamobile.Portamobile
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

class MainActivity : FlutterActivity() {
    private lateinit var store: VpnProfileStore
    private lateinit var logStore: ClientLogStore
    private var eventSink: EventChannel.EventSink? = null
    private var pendingVpnProfile: VpnProfile? = null
    private var pendingVpnResult: MethodChannel.Result? = null
    private var pendingQrResult: MethodChannel.Result? = null
    private var pendingInitialLink: String? = null

    private val tunnelReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                TunnelService.ACTION_STATUS -> emitSnapshot()
                TunnelService.ACTION_STATS -> {
                    val payload = JSONObject()
                        .put("bytesUploaded", intent.getLongExtra(TunnelService.EXTRA_TOTAL_UPLOAD, 0L))
                        .put("bytesDownloaded", intent.getLongExtra(TunnelService.EXTRA_TOTAL_DOWNLOAD, 0L))
                        .put("uploadRate", intent.getLongExtra(TunnelService.EXTRA_UPLOAD_BPS, 0L))
                        .put("downloadRate", intent.getLongExtra(TunnelService.EXTRA_DOWNLOAD_BPS, 0L))
                    emitEvent("traffic", payload)
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
        }
        store = VpnProfileStore(this)
        logStore = ClientLogStore(this)
        captureIncomingLink(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureIncomingLink(intent)
    }

    private fun captureIncomingLink(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        val data = intent.data ?: return
        if (!data.scheme.equals("porta", ignoreCase = true)) return
        val uri = data.toString().trim()
        if (uri.isEmpty()) return
        if (eventSink != null) {
            emitEvent("deepLink", JSONObject().put("uri", uri))
        } else {
            pendingInitialLink = uri
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        if (!::store.isInitialized) {
            store = VpnProfileStore(this)
            logStore = ClientLogStore(this)
        }

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, METHOD_CHANNEL)
            .setMethodCallHandler { call, result ->
                handleMethodCall(call, result)
            }

        EventChannel(flutterEngine.dartExecutor.binaryMessenger, EVENT_CHANNEL)
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                    eventSink = events
                    emitSnapshot()
                }

                override fun onCancel(arguments: Any?) {
                    eventSink = null
                }
            })
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter().apply {
            addAction(TunnelService.ACTION_STATUS)
            addAction(TunnelService.ACTION_STATS)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(tunnelReceiver, filter, STATUS_PERMISSION, null, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(tunnelReceiver, filter, STATUS_PERMISSION, null)
        }
        TunnelService.setUiStatsActive(true)
        emitSnapshot()
    }

    override fun onStop() {
        TunnelService.setUiStatsActive(false)
        try {
            unregisterReceiver(tunnelReceiver)
        } catch (_: IllegalArgumentException) {
        }
        super.onStop()
    }

    override fun onDestroy() {
        pendingVpnProfile = null
        pendingVpnResult?.error("CANCELLED", "Activity closed before VPN consent completed.", null)
        pendingVpnResult = null
        pendingQrResult?.success(null)
        pendingQrResult = null
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQUEST_VPN_CONSENT -> {
                val profile = pendingVpnProfile
                val result = pendingVpnResult
                pendingVpnProfile = null
                pendingVpnResult = null
                if (resultCode == Activity.RESULT_OK && profile != null) {
                    startForegroundTunnel(profile)
                    result?.success(snapshotJson().toString())
                } else {
                    result?.error("VPN_DENIED", "Android VPN permission was denied.", null)
                }
            }
            REQUEST_QR_SCAN -> {
                val result = pendingQrResult
                pendingQrResult = null
                val payload = if (resultCode == Activity.RESULT_OK) {
                    data?.getStringExtra(QrScannerActivity.EXTRA_PAYLOAD)
                } else {
                    null
                }
                result?.success(payload)
            }
        }
    }

    private fun handleMethodCall(call: MethodCall, result: MethodChannel.Result) {
        try {
            when (call.method) {
                "snapshot" -> result.success(snapshotJson().toString())
                "consumeInitialLink" -> {
                    val link = pendingInitialLink
                    pendingInitialLink = null
                    result.success(link)
                }
                "selectProfile" -> {
                    val id = call.argument<String>("id").orEmpty()
                    if (id.isNotEmpty()) store.select(id)
                    val snap = snapshotJson()
                    emitEvent("snapshot", snap)
                    result.success(snap.toString())
                }
                "saveProfile" -> {
                    val profile = buildProfileFromCall(call)
                    if (!store.save(profile)) {
                        val needsRecovery = store.read().second.needsRecovery
                        val msg = if (needsRecovery) {
                            "Saved profile storage needs recovery first; tap Restore Network to archive damaged entries."
                        } else {
                            "Could not save VPN profile."
                        }
                        result.error("SAVE_FAILED", msg, null)
                        return
                    }
                    store.select(profile.id)
                    val snap = snapshotJson()
                    emitEvent("snapshot", snap)
                    result.success(snap.toString())
                }
                "deleteProfile" -> {
                    val id = call.argument<String>("id").orEmpty()
                    if (TunnelService.currentProfileId() == id) {
                        stopTunnelService()
                    }
                    if (!store.delete(id)) {
                        val needsRecovery = store.read().second.needsRecovery
                        val msg = if (needsRecovery) {
                            "Saved profile storage needs recovery first; tap Restore Network to archive damaged entries."
                        } else {
                            "Could not delete VPN profile."
                        }
                        result.error("DELETE_FAILED", msg, null)
                        return
                    }
                    val snap = snapshotJson()
                    emitEvent("snapshot", snap)
                    result.success(snap.toString())
                }
                "connect" -> {
                    val id = call.argument<String>("id").orEmpty()
                    val profile = store.profiles().firstOrNull { it.id == id }
                        ?: store.profiles().firstOrNull()
                    if (profile == null) {
                        result.error("NO_PROFILE", "Select or create a profile first.", null)
                        return
                    }
                    val activeId = TunnelService.currentProfileId().orEmpty()
                    val rawStatus = TunnelService.currentStatus()
                    if (activeId.isNotEmpty() &&
                        !rawStatus.equals("Disconnected", ignoreCase = true) &&
                        activeId != profile.id
                    ) {
                        result.error(
                            "ALREADY_RUNNING",
                            "Disconnect the active profile before connecting another one.",
                            null,
                        )
                        return
                    }
                    store.select(profile.id)
                    val prepareIntent = VpnService.prepare(this)
                    if (prepareIntent != null) {
                        pendingVpnResult?.error("SUPERSEDED", "A newer VPN connection request was started.", null)
                        pendingVpnProfile = profile
                        pendingVpnResult = result
                        @Suppress("DEPRECATION")
                        startActivityForResult(prepareIntent, REQUEST_VPN_CONSENT)
                    } else {
                        startForegroundTunnel(profile)
                        val snap = snapshotJson()
                        emitEvent("snapshot", snap)
                        result.success(snap.toString())
                    }
                }
                "disconnect", "signInNetwork" -> {
                    stopTunnelService()
                    val snap = snapshotJson()
                    emitEvent("snapshot", snap)
                    result.success(snap.toString())
                }
                "restoreNetwork" -> {
                    stopTunnelService()
                    val (currentSnapshot, readResult) = store.read()
                    if (readResult.needsRecovery) {
                        if (!store.recover(currentSnapshot)) {
                            result.error("RECOVERY_FAILED", "Could not recover saved profile storage.", null)
                            return
                        }
                        store.restoreArchives()
                        logStore.add("Archived unreadable profile data and recovered readable profiles")
                    } else if (store.archiveCount() > 0) {
                        val restored = store.restoreArchives()
                        if (restored > 0) {
                            logStore.add("Restored $restored profile(s) from recovery archive")
                        }
                    }
                    val snap = snapshotJson()
                    emitEvent("snapshot", snap)
                    result.success(snap.toString())
                }
                "clearActivity" -> {
                    logStore.clear()
                    val snap = snapshotJson()
                    emitEvent("snapshot", snap)
                    result.success(snap.toString())
                }
                "exportActivityLog" -> {
                    val content = call.argument<String>("content").orEmpty()
                    val dir = getExternalFilesDir(null) ?: filesDir
                    val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
                    val outFile = File(dir, "porta-activity-$stamp.log")
                    outFile.writeText(content)
                    result.success(outFile.absolutePath)
                }
                "scanQrCode" -> {
                    pendingQrResult?.success(null)
                    pendingQrResult = result
                    @Suppress("DEPRECATION")
                    startActivityForResult(Intent(this, QrScannerActivity::class.java), REQUEST_QR_SCAN)
                }
                "listInstalledApps" -> {
                    result.success(installedLaunchableAppsJson().toString())
                }
                "isIgnoringBatteryOptimizations" -> {
                    val pm = getSystemService(PowerManager::class.java)
                    result.success(pm?.isIgnoringBatteryOptimizations(packageName) ?: true)
                }
                "getSmartStandby" -> {
                    result.success(TunnelService.isSmartStandbyEnabled(this))
                }
                "setSmartStandby" -> {
                    val enabled = call.argument<Boolean>("enabled") ?: true
                    TunnelService.setSmartStandbyEnabled(this, enabled)
                    result.success(enabled)
                }
                "requestIgnoreBatteryOptimizations" -> {
                    val pm = getSystemService(PowerManager::class.java)
                    if (pm?.isIgnoringBatteryOptimizations(packageName) == true) {
                        result.success(true)
                        return
                    }
                    val intent = Intent(
                        Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:$packageName"),
                    )
                    val launched = runCatching {
                        startActivity(intent)
                        true
                    }.getOrElse {
                        runCatching {
                            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                            true
                        }.getOrDefault(false)
                    }
                    result.success(launched)
                }
                "canAuthenticateBiometrics" -> {
                    result.success(canAuthenticateBiometrics())
                }
                "authenticateBiometric" -> {
                    val reason = call.argument<String>("reason")?.trim().orEmpty()
                        .ifEmpty { "Unlock Porta" }
                    authenticateWithBiometrics(reason, result)
                }
                "readAppLockConfig" -> {
                    val file = File(filesDir, "app-lock.json")
                    result.success(if (file.exists()) file.readText() else null)
                }
                "writeAppLockConfig" -> {
                    val content = call.argument<String>("content").orEmpty()
                    val file = File(filesDir, "app-lock.json")
                    val tmp = File(filesDir, "app-lock.json.tmp")
                    tmp.writeText(content)
                    if (!tmp.renameTo(file)) {
                        file.writeText(content)
                        tmp.delete()
                    }
                    result.success(true)
                }
                "readUiPrefs" -> {
                    val file = File(filesDir, "ui-prefs.json")
                    result.success(if (file.exists()) file.readText() else null)
                }
                "writeUiPrefs" -> {
                    val content = call.argument<String>("content").orEmpty()
                    val file = File(filesDir, "ui-prefs.json")
                    val tmp = File(filesDir, "ui-prefs.json.tmp")
                    tmp.writeText(content)
                    if (!tmp.renameTo(file)) {
                        file.writeText(content)
                        tmp.delete()
                    }
                    result.success(true)
                }
                "openExternalUrl" -> {
                    val raw = call.argument<String>("url")?.trim().orEmpty()
                    val hasControl = raw.any { it.code < 0x20 || it.code == 0x7F }
                    val uri = if (hasControl) null else runCatching { Uri.parse(raw) }.getOrNull()
                    val scheme = uri?.scheme?.lowercase(Locale.ROOT)
                    val host = uri?.host.orEmpty()
                    val userInfo = uri?.userInfo.orEmpty()
                    if (uri == null || (scheme != "http" && scheme != "https") || host.isEmpty() || userInfo.isNotEmpty()) {
                        result.success(false)
                        return
                    }
                    val launched = runCatching {
                        startActivity(Intent(Intent.ACTION_VIEW, uri))
                        true
                    }.getOrDefault(false)
                    result.success(launched)
                }
                "exportBackupFile" -> {
                    val content = call.argument<String>("content").orEmpty()
                    val dir = getExternalFilesDir(null) ?: filesDir
                    val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
                    val outFile = File(dir, "porta-backup-$stamp.porta-backup")
                    outFile.writeText(content)
                    result.success(outFile.absolutePath)
                }
                "exportBackupProfiles" -> {
                    val arr = JSONArray()
                    for (p in store.profiles()) {
                        arr.put(
                            JSONObject()
                                .put("id", p.id)
                                .put("name", p.name)
                                .put("serverUrl", p.server)
                                .put("token", p.token)
                                .put("backupServers", JSONArray(p.backupServers))
                                .put("manifestSources", JSONArray(p.manifestUrls))
                                .put("manifestKey", p.manifestKey)
                                .put("manifestSecret", p.manifestSecret)
                                .put("dohUrls", JSONArray(p.dohUrls))
                                .put("wsPath", p.wsPath)
                                .put("tlsSni", p.tlsSni)
                                .put("thumbprint", p.thumbprint)
                                .put("relays", JSONArray(p.relays))
                                .put("bypassChina", p.bypassChina)
                                .put("transport", p.transport)
                                .put("allowLan", p.allowLan)
                                .put("connectAtLogin", p.autoConnect)
                                .put("relay", p.relay)
                                .put("evasion", p.evasion)
                                .put("tlsEch", p.tlsEch)
                                .put("echConfig", p.echConfig)
                                .put("excludeRoutes", JSONArray(p.excludeRoutes))
                                .put("excludeDomains", JSONArray(p.excludeDomains))
                                .put("appMode", p.appMode.code)
                                .put("apps", JSONArray(p.apps)),
                        )
                    }
                    result.success(arr.toString())
                }
                else -> result.notImplemented()
            }
        } catch (error: Exception) {
            result.error("PORTA_ERROR", error.message ?: "Unexpected error", null)
        }
    }

    private fun buildProfileFromCall(call: MethodCall): VpnProfile {
        val id = call.argument<String>("id")?.trim().orEmpty()
        val rawServer = call.argument<String>("serverUrl")?.trim().orEmpty()
        val rawName = call.argument<String>("name")?.trim().orEmpty()
        val rawToken = call.argument<String>("token")?.trim().orEmpty()
        val rawBackups = call.argument<List<String>>("backupServers").orEmpty()
        val rawTransport = call.argument<String>("transport")?.trim().orEmpty().ifEmpty { "auto" }
        val normalizedTransport = normalizeProfileTransport(rawTransport)
        val allowLan = call.argument<Boolean>("allowLan") ?: false
        val autoConnect = call.argument<Boolean>("connectAtLogin") ?: false
        val bypassChinaArg = call.argument<Boolean>("bypassChina")
        val rawRelay = call.argument<String>("relay")?.trim().orEmpty()
        val excludeRoutesArg = call.argument<List<String>>("excludeRoutes")
        val normalizedExcludeRoutes = excludeRoutesArg?.let { raw ->
            val out = mutableListOf<String>()
            for (item in raw) {
                val trimmed = item.trim()
                if (trimmed.isEmpty()) continue
                require(isExcludedPrefix(trimmed)) { "Enter valid IPv4/IPv6 excluded route CIDRs." }
                if (trimmed !in out) out.add(trimmed)
            }
            require(out.size <= 64) { "At most 64 custom excluded routes are supported." }
            out
        }
        val excludeDomainsArg = call.argument<List<String>>("excludeDomains")
        val normalizedExcludeDomains = excludeDomainsArg?.let { raw ->
            val out = mutableListOf<String>()
            for (item in raw) {
                val trimmed = item.trim()
                if (trimmed.isEmpty()) continue
                val norm = normalizeExcludeDomain(trimmed)
                    ?: throw IllegalArgumentException("Enter valid excluded domain names (e.g. corp.example.com).")
                if (norm !in out) out.add(norm)
            }
            require(out.size <= 64) { "At most 64 custom excluded domains are supported." }
            out
        }
        val appModeArg = call.argument<String>("appMode")
        val appsArg = call.argument<List<String>>("apps")
        val normalizedApps = appsArg
            ?.map(String::trim)
            ?.filter { isPackageName(it) && it != packageName }
            ?.distinct()
            ?.take(MAX_PROFILE_APPS)
        val evasionArg = call.argument<String>("evasion")
        val tlsEchArg = call.argument<String>("tlsEch")
        val echConfigArg = call.argument<String>("echConfig")
        val normalizedEchConfig = if (echConfigArg != null) {
            val trimmed = echConfigArg.trim()
            if (trimmed.isEmpty()) {
                ""
            } else {
                normalizeEchConfig(trimmed)
                    ?: throw IllegalArgumentException("Enter a valid base64-encoded ECHConfigList.")
            }
        } else {
            null
        }

        val existing = if (id.isNotEmpty()) store.profiles().firstOrNull { it.id == id } else null
        val parsedUri = ProfileQr.parse(rawServer)
        if (rawServer.startsWith("porta://", ignoreCase = true) && parsedUri == null) {
            throw IllegalArgumentException("Enter a valid porta://profile link.")
        }
        if (parsedUri != null) {
            val imported = parsedUri.newProfile()
            val mergedEvasion = if (evasionArg != null) {
                val normalized = normalizeProfileEvasion(evasionArg)
                if (normalized.isEmpty() || (normalized == "auto" && imported.evasion.isNotEmpty())) {
                    imported.evasion
                } else {
                    normalized
                }
            } else {
                imported.evasion
            }
            val mergedTlsEch = if (tlsEchArg != null) {
                val normalized = normalizeProfileTlsEch(tlsEchArg)
                if (normalized.isEmpty() || (normalized == "auto" && imported.tlsEch.isNotEmpty())) {
                    imported.tlsEch
                } else {
                    normalized
                }
            } else {
                imported.tlsEch
            }
            val mergedEchConfig = if (!normalizedEchConfig.isNullOrEmpty()) {
                normalizedEchConfig
            } else {
                imported.echConfig
            }
            val merged = imported.copy(
                id = existing?.id ?: imported.id,
                name = rawName.ifEmpty { imported.name },
                token = rawToken.ifEmpty { imported.token.ifEmpty { existing?.token.orEmpty() } },
                allowLan = if (existing == null) {
                    allowLan || (parsedUri.allowLan == true)
                } else {
                    allowLan
                },
                autoConnect = autoConnect,
                bypassChina = if (existing == null) {
                    (bypassChinaArg == true) || imported.bypassChina
                } else {
                    bypassChinaArg ?: imported.bypassChina
                },
                transport = if (normalizedTransport == "auto") imported.transport else normalizedTransport,
                relay = rawRelay.ifEmpty { imported.relay },
                appMode = if (appModeArg != null) AppMode.fromCode(appModeArg) else (existing?.appMode ?: imported.appMode),
                apps = normalizedApps ?: (existing?.apps ?: imported.apps),
                excludeRoutes = normalizedExcludeRoutes ?: imported.excludeRoutes.ifEmpty { existing?.excludeRoutes.orEmpty() },
                excludeDomains = normalizedExcludeDomains ?: imported.excludeDomains.ifEmpty { existing?.excludeDomains.orEmpty() },
                evasion = mergedEvasion,
                tlsEch = mergedTlsEch,
                echConfig = mergedEchConfig,
            )
            require(merged.hasEndpointOrManifest()) { "Enter a valid https:// gateway URL or porta://profile link." }
            require(isValidToken(merged.token)) { "Enter a valid access token." }
            return merged
        }

        val token = rawToken.ifEmpty { existing?.token.orEmpty() }
        val server = rawServer.ifEmpty { existing?.server.orEmpty() }
        require(server.isEmpty() || isHttpsOrigin(server)) {
            "Enter a valid https:// gateway URL or porta://profile link."
        }
        val filteredBackups = rawBackups.filter(::isHttpsOrigin)
        if (rawToken.isEmpty() && existing != null && existing.token.isNotEmpty()) {
            val allowedOrigins = buildSet {
                if (existing.server.isNotEmpty()) add(existing.server.trim().trimEnd('/').lowercase())
                for (bk in existing.backupServers) {
                    if (bk.isNotEmpty()) add(bk.trim().trimEnd('/').lowercase())
                }
            }
            val nextOrigins = buildList {
                if (server.isNotEmpty()) add(server.trim().trimEnd('/').lowercase())
                for (bk in filteredBackups) {
                    if (bk.isNotEmpty()) add(bk.trim().trimEnd('/').lowercase())
                }
            }
            require(nextOrigins.all { it in allowedOrigins }) {
                "Re-enter the access token when changing the gateway or adding backup servers."
            }
        }
        val effectiveTlsEch = if (tlsEchArg != null) normalizeProfileTlsEch(tlsEchArg) else existing?.tlsEch.orEmpty()
        val resolvedEvasion = when {
            evasionArg == null -> existing?.evasion.orEmpty()
            evasionArg.trim().equals("custom", ignoreCase = true) &&
                existing?.evasion?.trim()?.startsWith("{") == true -> {
                if (tlsEchArg != null) {
                    runCatching {
                        JSONObject(existing.evasion).put("tls_ech", effectiveTlsEch).toString()
                    }.getOrElse { existing.evasion }
                } else {
                    existing.evasion
                }
            }
            else -> normalizeProfileEvasion(evasionArg)
        }
        require(rawRelay.isEmpty() || isRelayAddress(rawRelay)) {
            "Enter a valid relay IP:PORT address."
        }
        val existingManifests = existing?.manifestUrls.orEmpty()
        val validOriginSet = buildSet {
            if (server.isNotEmpty()) add(server.trim().trimEnd('/').lowercase())
            for (bk in filteredBackups) {
                if (bk.isNotEmpty()) add(bk.trim().trimEnd('/').lowercase())
            }
        }
        val prunedRelays = existing?.relays.orEmpty().let { list ->
            if (existingManifests.isNotEmpty()) {
                list
            } else {
                list.filter { entry ->
                    val originPart = entry.substringBefore('=', missingDelimiterValue = "")
                    originPart.isEmpty() || originPart.trim().trimEnd('/').lowercase() in validOriginSet
                }
            }
        }
        val profile = VpnProfile(
            id = existing?.id ?: UUID.randomUUID().toString(),
            name = rawName.ifEmpty { existing?.name ?: "Porta" },
            server = server,
            token = token,
            autoConnect = autoConnect,
            backupServers = filteredBackups,
            allowLan = allowLan,
            appMode = if (appModeArg != null) AppMode.fromCode(appModeArg) else (existing?.appMode ?: AppMode.ALL),
            apps = normalizedApps ?: existing?.apps.orEmpty(),
            relay = rawRelay,
            transport = normalizeProfileTransport(rawTransport),
            relays = prunedRelays,
            manifestUrls = existingManifests,
            manifestKey = existing?.manifestKey.orEmpty(),
            manifestSecret = existing?.manifestSecret.orEmpty(),
            dohUrls = existing?.dohUrls.orEmpty(),
            wsPath = existing?.wsPath.orEmpty(),
            tlsSni = existing?.tlsSni.orEmpty(),
            thumbprint = existing?.thumbprint.orEmpty(),
            bypassChina = bypassChinaArg ?: (existing?.bypassChina ?: false),
            excludeRoutes = normalizedExcludeRoutes ?: existing?.excludeRoutes.orEmpty(),
            excludeDomains = normalizedExcludeDomains ?: existing?.excludeDomains.orEmpty(),
            evasion = resolvedEvasion,
            tlsEch = effectiveTlsEch,
            echConfig = normalizedEchConfig ?: existing?.echConfig.orEmpty(),
        )
        require(profile.hasEndpointOrManifest()) { "Enter a valid https:// gateway URL or porta://profile link." }
        require(isValidToken(profile.token)) { "Enter a valid access token." }
        require(profile.relay.isEmpty() || profile.backupServers.isEmpty()) {
            "A single relay address cannot be combined with backup servers; use per-gateway origin=IP:PORT relays."
        }
        return profile
    }

    private fun canAuthenticateBiometrics(): Boolean {
        // Require API 29+ where BiometricManager and device-credential fallback
        // agree strictly with authenticateWithBiometrics(); API 26-28 uses PIN lock.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bm = getSystemService(BiometricManager::class.java) ?: return false
            val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.BIOMETRIC_WEAK or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
            return bm.canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val bm = getSystemService(BiometricManager::class.java)
            @Suppress("DEPRECATION")
            if (bm?.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS) {
                return true
            }
            val km = getSystemService(KeyguardManager::class.java)
            return km?.isDeviceSecure == true
        }
        return false
    }

    private fun authenticateWithBiometrics(reason: String, result: MethodChannel.Result) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            result.success(false)
            return
        }
        val responded = java.util.concurrent.atomic.AtomicBoolean(false)
        fun finish(ok: Boolean) {
            if (responded.compareAndSet(false, true)) {
                runOnUiThread { result.success(ok) }
            }
        }
        try {
            val builder = BiometricPrompt.Builder(this)
                .setTitle(getString(R.string.app_name))
                .setSubtitle(reason)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.BIOMETRIC_WEAK or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setDeviceCredentialAllowed(true)
            }
            val prompt = builder.build()
            prompt.authenticate(
                CancellationSignal(),
                mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult?) {
                        finish(true)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        finish(false)
                    }

                    override fun onAuthenticationFailed() {
                        // Let the system prompt allow retries until cancelled or locked out.
                    }
                },
            )
        } catch (_: Exception) {
            finish(false)
        }
    }

    private fun installedLaunchableAppsJson(): JSONArray {
        val pm = packageManager
        val launchIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        @Suppress("DEPRECATION")
        val resolved = pm.queryIntentActivities(launchIntent, 0)
        val seen = LinkedHashMap<String, Pair<String, Boolean>>()
        for (info in resolved) {
            val pkg = info.activityInfo?.packageName?.trim().orEmpty()
            if (pkg.isEmpty() || pkg == packageName || !isPackageName(pkg)) continue
            if (seen.containsKey(pkg)) continue
            val label = runCatching { info.loadLabel(pm)?.toString()?.trim().orEmpty() }
                .getOrDefault("")
            val appFlags = info.activityInfo?.applicationInfo?.flags ?: 0
            val isSystem = (appFlags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (appFlags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            seen[pkg] = (label.ifEmpty { pkg }) to isSystem
        }
        val sorted = seen.entries.sortedWith(
            compareBy<Map.Entry<String, Pair<String, Boolean>>> { it.value.first.lowercase(Locale.ROOT) }
                .thenBy { it.key },
        )
        val out = JSONArray()
        for ((pkg, entry) in sorted) {
            out.put(
                JSONObject()
                    .put("packageName", pkg)
                    .put("label", entry.first)
                    .put("isSystemApp", entry.second),
            )
        }
        return out
    }

    private fun startForegroundTunnel(profile: VpnProfile) {
        val intent = TunnelService.startIntent(this, profile)
        startForegroundService(intent)
    }

    private fun stopTunnelService() {
        startService(Intent(this, TunnelService::class.java).setAction(TunnelService.ACTION_STOP))
    }

    private fun emitSnapshot() {
        emitEvent("snapshot", snapshotJson())
    }

    private fun emitEvent(kind: String, payload: JSONObject) {
        if (eventSink == null) return
        val encoded = JSONObject()
            .put("event", kind)
            .put("payload", payload)
            .toString()
        runOnUiThread {
            eventSink?.success(encoded)
        }
    }

    private fun snapshotJson(): JSONObject {
        val (_, readResult) = store.read()
        val profiles = readResult.profiles
        val storageNeedsRecovery = readResult.needsRecovery
        val selectedId = store.selectedProfileId() ?: profiles.firstOrNull()?.id.orEmpty()
        val activeId = TunnelService.currentProfileId().orEmpty()
        val rawStatus = TunnelService.currentStatus()
        val details = TunnelService.currentConnectionDetails()
        val traffic = TunnelService.currentTrafficSnapshot()

        val connected = rawStatus.startsWith("Connected", ignoreCase = true)
        val running = activeId.isNotEmpty() && !rawStatus.equals("Disconnected", ignoreCase = true)
        val tone = when {
            connected -> "connected"
            (!running && storageNeedsRecovery) ||
                rawStatus.contains("blocked", ignoreCase = true) ||
                rawStatus.contains("failed", ignoreCase = true) ||
                rawStatus.contains("rejected", ignoreCase = true) ||
                rawStatus.contains("expired", ignoreCase = true) -> "danger"
            rawStatus.contains("reconnect", ignoreCase = true) ||
                rawStatus.contains("retrying", ignoreCase = true) -> "warning"
            running -> "working"
            else -> "offline"
        }

        val profilesArray = JSONArray()
        for (p in profiles) {
            val isActive = p.id == activeId
            profilesArray.put(
                JSONObject()
                    .put("id", p.id)
                    .put("name", p.name)
                    .put("serverUrl", p.server)
                    .put("backupServers", JSONArray(p.backupServers))
                    .put("manifestSources", JSONArray(p.manifestUrls))
                    .put("bypassChina", p.bypassChina)
                    .put("transport", p.transport)
                    .put("allowLan", p.allowLan)
                    .put("connectAtLogin", p.autoConnect)
                    .put("relay", p.relay)
                    .put(
                        "evasion",
                        if (p.evasion.trim().startsWith("{")) "custom" else p.evasion.ifEmpty { "off" },
                    )
                    .put("tlsEch", p.tlsEch.ifEmpty { "off" })
                    .put("echConfig", p.echConfig)
                    .put("excludeRoutes", JSONArray(p.excludeRoutes))
                    .put("excludeDomains", JSONArray(p.excludeDomains))
                    .put("appMode", p.appMode.code)
                    .put("apps", JSONArray(p.apps))
                    .put("browser", "auto")
                    .put("selected", p.id == selectedId)
                    .put("active", isActive)
                    .put("status", if (isActive) rawStatus else ""),
            )
        }

        val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)
        val activityArray = JSONArray()
        for (entry in logStore.entries()) {
            activityArray.put("${timeFormat.format(Date(entry.timestampMillis))} ${entry.message}")
        }

        val splitRoutes = JSONArray()
        val splitDns = JSONArray()
        if (details != null && !details.routing.isFullTunnel) {
            details.routing.routes.forEach { splitRoutes.put(it.toString()) }
            details.routing.dnsDomains.forEach { splitDns.put(it) }
        }

        val versionName = try {
            packageManager.getPackageInfo(packageName, 0).versionName.orEmpty()
        } catch (_: Exception) {
            "0.1.92"
        }

        val evasionTelemetry = runCatching { JSONObject(Portamobile.evasionTelemetry()) }.getOrNull()

        val effectiveStatus = when {
            connected -> "Connected"
            !running && storageNeedsRecovery -> "Action required"
            else -> rawStatus
        }
        val effectiveDetail = when {
            connected -> rawStatus
            !running && storageNeedsRecovery -> "Saved profile storage needs recovery; tap Restore Network to archive damaged entries."
            profiles.isEmpty() -> "Add a profile to connect securely."
            else -> ""
        }

        return JSONObject()
            .put("platform", "android")
            .put("version", versionName)
            .put("profiles", profilesArray)
            .put("selectedProfileId", selectedId)
            .put("activeProfileId", activeId)
            .put("status", effectiveStatus)
            .put("detail", effectiveDetail)
            .put("tone", tone)
            .put("running", running)
            .put("connected", connected)
            .put("restoring", false)
            .put("disconnecting", false)
            .put("recoveryAvailable", storageNeedsRecovery)
            .put("startupBlocked", false)
            .put("address", details?.address.orEmpty())
            .put("transport", details?.transport.orEmpty())
            .put("mtu", details?.mtu ?: 0)
            .put("connectedAt", "")
            .put("connectedServer", if (connected) TunnelService.currentConnectedServer() else "")
            .put("bytesUploaded", traffic.totalUploadedBytes)
            .put("bytesDownloaded", traffic.totalDownloadedBytes)
            .put("uploadRate", traffic.uploadBytesPerSecond)
            .put("downloadRate", traffic.downloadBytesPerSecond)
            .put("accountExpiresAt", details?.account?.expiresAtSeconds ?: 0L)
            .put("quotaBytes", details?.account?.quotaBytes ?: 0L)
            .put("quotaUsedBytes", details?.account?.quotaUsedBytes)
            .put("rateLimitKbps", details?.account?.rateLimitKbps ?: 0)
            .put("accountDenial", "")
            .put("splitRoutes", splitRoutes)
            .put("splitDnsDomains", splitDns)
            .put("directPeers", JSONArray())
            .put("signInUntil", "")
            .put("signInSuggested", false)
            .put("evasionTelemetry", evasionTelemetry ?: JSONObject.NULL)
            .put("activity", activityArray)
    }

    companion object {
        private const val METHOD_CHANNEL = "dev.porta/tunnel"
        private const val EVENT_CHANNEL = "dev.porta/events"
        private const val STATUS_PERMISSION = "dev.porta.android.permission.STATUS"
        private const val REQUEST_VPN_CONSENT = 4101
        private const val REQUEST_QR_SCAN = 4102
    }
}
