package dev.rourunisen.tapauth.ui.navigation

import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.listSaver
import dev.rourunisen.tapauth.AppScreen
import dev.rourunisen.tapauth.data.PairingUrl
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/** Screen tags for [AppScreenSaver]; the saved form is a plain `List<String>`. */
private const val SAVED_HOME = "home"

private const val SAVED_SCANNER = "scanner"

private const val SAVED_PAIRING = "pairing"

private const val SAVED_DEVICE_LIST = "devices"

private const val SAVED_SETTINGS = "settings"

private val inMemoryPairingUrls = ConcurrentHashMap<String, PairingUrl>()

private fun restorePairingScreen(saved: List<String>): AppScreen {
    val token = saved.getOrNull(1) ?: return AppScreen.Home
    val url = inMemoryPairingUrls[token] ?: return AppScreen.Home
    return AppScreen.Pairing(url)
}

/**
 * Saves the current screen across a configuration change, so a rotation keeps the user where they
 * were instead of dropping them back to [AppScreen.Home].
 *
 * [AppScreen.Pairing] carries a [PairingUrl] with sensitive pairing secrets (`pairingPsk`,
 * `sessionId`, `publicKey`). Rather than writing those secrets into Android's saved instance state
 * `Bundle`, we retain the [PairingUrl] in an in-memory map keyed by a random token and persist only
 * the token. Configuration changes within the same process restore the pairing screen intact;
 * process death drops the in-memory map and safely returns [AppScreen.Home].
 */
internal object AppScreenSaver :
    Saver<AppScreen, Any> by listSaver(
        save = { screen ->
            when (screen) {
                AppScreen.Home -> listOf(SAVED_HOME)
                AppScreen.Scanner -> listOf(SAVED_SCANNER)
                AppScreen.DeviceList -> listOf(SAVED_DEVICE_LIST)
                AppScreen.Settings -> listOf(SAVED_SETTINGS)
                is AppScreen.Pairing -> {
                    inMemoryPairingUrls.clear()
                    val token = UUID.randomUUID().toString()
                    inMemoryPairingUrls[token] = screen.url
                    listOf(SAVED_PAIRING, token)
                }
            }
        },
        restore = { saved ->
            when (saved.firstOrNull()) {
                SAVED_SCANNER -> AppScreen.Scanner
                SAVED_DEVICE_LIST -> AppScreen.DeviceList
                SAVED_SETTINGS -> AppScreen.Settings
                SAVED_PAIRING -> restorePairingScreen(saved)
                else -> AppScreen.Home
            }
        },
    ) {
    internal fun clearInMemoryTokensForTest() {
        inMemoryPairingUrls.clear()
    }
}
