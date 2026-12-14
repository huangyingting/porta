package dev.porta.android

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.widget.RemoteViews

/**
 * Private non-exported receiver invoked exclusively via Porta's own
 * PendingIntent from the home screen widget so third-party apps cannot forge
 * VPN connect/disconnect broadcasts.
 */
class PortaWidgetActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == PortaWidgetProvider.ACTION_WIDGET_TOGGLE) {
            PortaWidgetProvider.handleToggle(context)
        }
    }
}

/**
 * Native Android home screen AppWidget displaying live Porta VPN status and
 * active profile with a one-tap connect/disconnect toggle.
 */
class PortaWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray,
    ) {
        for (appWidgetId in appWidgetIds) {
            updateWidget(context, appWidgetManager, appWidgetId)
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == TunnelService.ACTION_STATUS ||
            intent.action == ACTION_WIDGET_REFRESH
        ) {
            refreshAll(context)
        }
    }

    companion object {
        const val ACTION_WIDGET_TOGGLE = "dev.porta.android.WIDGET_TOGGLE"
        const val ACTION_WIDGET_REFRESH = "dev.porta.android.WIDGET_REFRESH"

        internal fun handleToggle(context: Context) {
            val store = VpnProfileStore(context)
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
                context.startService(
                    Intent(context, TunnelService::class.java).setAction(TunnelService.ACTION_STOP),
                )
                refreshAll(context)
                return
            }
            if (profile == null || !profile.hasEndpointOrManifest() || VpnService.prepare(context) != null) {
                val launch = Intent(context, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
                context.startActivity(launch)
                return
            }
            context.startForegroundService(TunnelService.startIntent(context, profile))
            refreshAll(context)
        }

        fun requestRefresh(context: Context) {
            runCatching { refreshAll(context) }
        }

        private fun refreshAll(context: Context) {
            val manager = AppWidgetManager.getInstance(context) ?: return
            val ids = manager.getAppWidgetIds(
                ComponentName(context, PortaWidgetProvider::class.java),
            )
            if (ids.isEmpty()) return
            for (id in ids) {
                updateWidget(context, manager, id)
            }
        }

        private fun updateWidget(
            context: Context,
            manager: AppWidgetManager,
            appWidgetId: Int,
        ) {
            val store = VpnProfileStore(context)
            val profiles = store.profiles()
            val activeId = TunnelService.currentProfileId() ?: store.selectedProfileId()
            val profile = profiles.firstOrNull { it.id == activeId } ?: profiles.firstOrNull()
            val status = TunnelService.currentStatus()
            val visual = classifyQuickTile(
                status,
                profile != null,
                profile?.name,
                isRunning = TunnelService.isRunning(),
            )

            val views = RemoteViews(context.packageName, R.layout.porta_widget)
            views.setTextViewText(
                R.id.porta_widget_title,
                profile?.name?.ifBlank { null } ?: context.getString(R.string.app_name),
            )
            val statusText = when {
                status.startsWith("Connected") -> context.getString(R.string.tile_connected)
                visual.isConnectingOrConnected -> context.getString(R.string.connecting)
                profile == null -> context.getString(R.string.tile_no_profile)
                else -> context.getString(R.string.disconnected)
            }
            views.setTextViewText(R.id.porta_widget_status, statusText)
            views.setTextViewText(
                R.id.porta_widget_action,
                context.getString(
                    if (visual.isConnectingOrConnected) {
                        R.string.widget_toggle_disconnect
                    } else {
                        R.string.widget_toggle_connect
                    },
                ),
            )

            val toggleIntent = Intent(context, PortaWidgetActionReceiver::class.java)
                .setAction(ACTION_WIDGET_TOGGLE)
            val togglePending = PendingIntent.getBroadcast(
                context,
                appWidgetId,
                toggleIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            views.setOnClickPendingIntent(R.id.porta_widget_action, togglePending)

            val openIntent = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
            val openPending = PendingIntent.getActivity(
                context,
                appWidgetId + 10_000,
                openIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            views.setOnClickPendingIntent(R.id.porta_widget_root, openPending)

            manager.updateAppWidget(appWidgetId, views)
        }
    }
}
