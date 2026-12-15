package dev.porta.android

import android.content.Context
import android.util.Log
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

internal data class ClientLogEntry(
    val timestampMillis: Long,
    val message: String,
)

internal class ClientLogStore(context: Context) {
    private val preferences = context.applicationContext
        .getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)

    fun add(message: String) {
        synchronized(LOCK) {
            val cache = ensureLoadedUnlocked()
            while (cache.size >= MAX_ENTRIES) {
                cache.removeFirst()
            }
            cache.addLast(
                ClientLogEntry(
                    timestampMillis = System.currentTimeMillis(),
                    message = message.replace(Regex("\\s+"), " ").trim().take(MAX_MESSAGE_LENGTH),
                ),
            )
            persistUnlocked(cache)
        }
    }

    fun entries(): List<ClientLogEntry> = synchronized(LOCK) {
        ensureLoadedUnlocked().toList()
    }

    private fun ensureLoadedUnlocked(): ArrayDeque<ClientLogEntry> {
        cachedEntries?.let { return it }
        val loaded = ArrayDeque<ClientLogEntry>(MAX_ENTRIES)
        val encoded = preferences.getString(KEY_ENTRIES, null)
        if (encoded != null) {
            try {
                val entries = JSONArray(encoded)
                for (index in 0 until entries.length()) {
                    val item = entries.getJSONObject(index)
                    loaded.addLast(
                        ClientLogEntry(
                            item.getLong(KEY_TIMESTAMP),
                            item.getString(KEY_MESSAGE),
                        ),
                    )
                }
            } catch (error: JSONException) {
                Log.e(TAG, "Could not read the client event log", error)
            }
        }
        cachedEntries = loaded
        return loaded
    }

    private fun persistUnlocked(entries: ArrayDeque<ClientLogEntry>) {
        val encoded = JSONArray()
        for (entry in entries) {
            encoded.put(
                JSONObject()
                    .put(KEY_TIMESTAMP, entry.timestampMillis)
                    .put(KEY_MESSAGE, entry.message),
            )
        }
        preferences.edit().putString(KEY_ENTRIES, encoded.toString()).apply()
    }

    fun clear() {
        synchronized(LOCK) {
            cachedEntries?.clear()
            cachedEntries = ArrayDeque()
            preferences.edit().remove(KEY_ENTRIES).apply()
        }
    }

    companion object {
        private const val TAG = "ClientLogStore"
        private const val PREFERENCES = "client_log"
        private const val KEY_ENTRIES = "entries"
        private const val KEY_TIMESTAMP = "timestamp"
        private const val KEY_MESSAGE = "message"
        private const val MAX_ENTRIES = 200
        private const val MAX_MESSAGE_LENGTH = 240
        private val LOCK = Any()
        private var cachedEntries: ArrayDeque<ClientLogEntry>? = null
    }
}
