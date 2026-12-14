package dev.porta.android

import android.service.quicksettings.Tile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PortaTileServiceTest {
    @Test
    fun classifiesConnectedConnectingDisconnectedAndUnavailableStates() {
        val connected = classifyQuickTile("Connected over HTTP/3", hasProfile = true, profileName = "Tokyo")
        assertEquals(Tile.STATE_ACTIVE, connected.tileState)
        assertTrue(connected.isConnectingOrConnected)
        assertEquals("Tokyo", connected.subtitle)

        val connecting = classifyQuickTile("Connecting", hasProfile = true, profileName = "Tokyo")
        assertEquals(Tile.STATE_ACTIVE, connecting.tileState)
        assertTrue(connecting.isConnectingOrConnected)
        assertEquals("Connecting", connecting.subtitle)

        val reconnecting = classifyQuickTile("Reconnecting in 3s", hasProfile = true, profileName = "Tokyo")
        assertEquals(Tile.STATE_ACTIVE, reconnecting.tileState)
        assertTrue(reconnecting.isConnectingOrConnected)

        val retrying = classifyQuickTile(
            "Connection lost; retrying in 5s",
            hasProfile = true,
            profileName = "Tokyo",
            isRunning = true,
        )
        assertEquals(Tile.STATE_ACTIVE, retrying.tileState)
        assertTrue(retrying.isConnectingOrConnected)
        assertEquals("Connecting", retrying.subtitle)

        val disconnected = classifyQuickTile("Disconnected", hasProfile = true, profileName = "Tokyo")
        assertEquals(Tile.STATE_INACTIVE, disconnected.tileState)
        assertFalse(disconnected.isConnectingOrConnected)
        assertEquals("Tokyo", disconnected.subtitle)

        val noProfile = classifyQuickTile("Disconnected", hasProfile = false, profileName = null)
        assertEquals(Tile.STATE_UNAVAILABLE, noProfile.tileState)
        assertFalse(noProfile.isConnectingOrConnected)
        assertEquals("No profile", noProfile.subtitle)
    }

    @Test
    fun alwaysOnSelectsValidSelectedProfileOrFallsBackToFirstValid() {
        val invalid = VpnProfile(
            id = "bad",
            name = "Broken",
            server = "http://insecure.example",
            token = "",
            autoConnect = false,
        )
        val validA = VpnProfile(
            id = "a",
            name = "Tokyo",
            server = "https://jp.porta.example:443",
            token = "valid-token-0123456789",
            autoConnect = true,
        )
        val validB = VpnProfile(
            id = "b",
            name = "Singapore",
            server = "https://sg.porta.example:443",
            token = "valid-token-abcdefghij",
            autoConnect = false,
        )
        assertEquals(validB, selectAlwaysOnProfile(listOf(invalid, validA, validB), "b"))
        assertEquals(validA, selectAlwaysOnProfile(listOf(invalid, validA, validB), "bad"))
        assertEquals(null, selectAlwaysOnProfile(listOf(invalid), "bad"))

        // Sticky restart restores the previously active profile even if another
        // profile was subsequently selected in the UI.
        assertEquals(
            validA,
            selectRestartProfile(
                profiles = listOf(invalid, validA, validB),
                lastActiveId = "a",
                selectedId = "b",
                isStickyRestart = true,
            ),
        )
        // Always-On explicit start follows the currently selected profile.
        assertEquals(
            validB,
            selectRestartProfile(
                profiles = listOf(invalid, validA, validB),
                lastActiveId = "a",
                selectedId = "b",
                isStickyRestart = false,
            ),
        )
    }
}
