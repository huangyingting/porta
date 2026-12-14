package dev.porta.android

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

internal data class QuickTileVisual(
    val tileState: Int,
    val isConnectingOrConnected: Boolean,
    val subtitle: String,
)

internal fun classifyQuickTile(
    status: String,
    hasProfile: Boolean,
    profileName: String?,
    isRunning: Boolean = false,
): QuickTileVisual {
    val trimmed = status.trim()
    val connected = trimmed.startsWith("Connected")
    val connecting = trimmed == "Connecting" ||
        trimmed.startsWith("Reconnecting") ||
        trimmed.startsWith("Waiting for a network") ||
        trimmed.contains("retrying in", ignoreCase = true)
    val labelProfile = profileName?.trim().orEmpty()
    return when {
        connected -> QuickTileVisual(
            tileState = Tile.STATE_ACTIVE,
            isConnectingOrConnected = true,
            subtitle = labelProfile.ifEmpty { "Connected" },
        )
        connecting || isRunning -> QuickTileVisual(
            tileState = Tile.STATE_ACTIVE,
            isConnectingOrConnected = true,
            subtitle = "Connecting",
        )
        !hasProfile -> QuickTileVisual(
            tileState = Tile.STATE_UNAVAILABLE,
            isConnectingOrConnected = false,
            subtitle = "No profile",
        )
        else -> QuickTileVisual(
            tileState = Tile.STATE_INACTIVE,
            isConnectingOrConnected = false,
            subtitle = labelProfile.ifEmpty { "Disconnected" },
        )
    }
}

class PortaTileService : TileService() {
    private var receiverRegistered = false

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            refreshTile()
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        registerStatusReceiver()
        refreshTile()
    }

    override fun onStopListening() {
        unregisterStatusReceiver()
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val store = VpnProfileStore(this)
        val profiles = store.profiles()
        val selectedId = store.selectedProfileId()
        val profile = profiles.firstOrNull { it.id == selectedId } ?: profiles.firstOrNull()
        val visual = classifyQuickTile(
            TunnelService.currentStatus(),
            profile != null,
            profile?.name,
            isRunning = TunnelService.isRunning(),
        )

        if (visual.isConnectingOrConnected) {
            startService(Intent(this, TunnelService::class.java).setAction(TunnelService.ACTION_STOP))
            refreshTile()
            return
        }

        if (profile == null || !profile.hasEndpointOrManifest() || VpnService.prepare(this) != null) {
            openAppAndCollapse()
            return
        }

        startForegroundService(TunnelService.startIntent(this, profile))
        refreshTile()
    }

    private fun openAppAndCollapse() {
        val launch = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(
                this,
                TILE_LAUNCH_REQUEST_CODE,
                launch,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(launch)
        }
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val store = VpnProfileStore(this)
        val profiles = store.profiles()
        val activeId = TunnelService.currentProfileId() ?: store.selectedProfileId()
        val profile = profiles.firstOrNull { it.id == activeId } ?: profiles.firstOrNull()
        val visual = classifyQuickTile(
            TunnelService.currentStatus(),
            profile != null,
            profile?.name,
            isRunning = TunnelService.isRunning(),
        )

        tile.label = getString(R.string.app_name)
        tile.state = visual.tileState
        if (Build.VERSION.SDK_INT >= 29) {
            tile.subtitle = when (visual.subtitle) {
                "Connected" -> getString(R.string.tile_connected)
                "Connecting" -> getString(R.string.connecting)
                "No profile" -> getString(R.string.tile_no_profile)
                "Disconnected" -> getString(R.string.disconnected)
                else -> visual.subtitle
            }
        }
        tile.updateTile()
    }

    private fun registerStatusReceiver() {
        if (receiverRegistered) return
        val filter = IntentFilter(TunnelService.ACTION_STATUS)
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(statusReceiver, filter, RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(statusReceiver, filter)
        }
        receiverRegistered = true
    }

    private fun unregisterStatusReceiver() {
        if (!receiverRegistered) return
        runCatching { unregisterReceiver(statusReceiver) }
        receiverRegistered = false
    }

    companion object {
        private const val TILE_LAUNCH_REQUEST_CODE = 1401

        internal fun requestRefresh(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, PortaTileService::class.java))
            }
        }
    }
}
