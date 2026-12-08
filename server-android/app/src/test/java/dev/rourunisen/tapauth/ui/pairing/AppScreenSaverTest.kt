package dev.rourunisen.tapauth.ui.pairing

import androidx.compose.runtime.saveable.SaverScope
import dev.rourunisen.tapauth.AppScreen
import dev.rourunisen.tapauth.data.PairingUrl
import dev.rourunisen.tapauth.ui.navigation.AppScreenSaver
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-trips [AppScreenSaver], the piece a configuration change depends on.
 *
 * What a rotation actually runs is `rememberSaveable`, which needs a composition and is not
 * exercised here; what *is* exercised is the saver it delegates to, through the same `Saver` API
 * Compose calls: `save` produces the persisted form and `restore` rebuilds the screen from it. A
 * field dropped from either half fails these tests — and in production would turn every rotation
 * into a fresh handshake (no `sessionId`/`publicKey`) or a pairing with no endpoint to reach (no
 * `port`/`ip4`/`ip6`).
 */
class AppScreenSaverTest {

    private val scope = SaverScope { true }

    @After
    fun tearDown() {
        AppScreenSaver.clearInMemoryTokensForTest()
    }

    private fun save(screen: AppScreen): Any? = with(AppScreenSaver) { scope.save(screen) }

    private fun roundTrip(screen: AppScreen): AppScreen? {
        val saved = save(screen) ?: return null
        return AppScreenSaver.restore(saved)
    }

    private val fullUrl =
        PairingUrl(
            version = 2,
            sessionId = "00112233445566778899aabbccddeeff",
            publicKey = "1111111111111111111111111111111111111111111111111111111111111111",
            pairingPsk = "2222222222222222222222222222222222222222222222222222222222222222",
            port = 36692,
            ipv4 = "192.168.1.20",
            ipv6 = "fd00::1",
        )

    @Test
    fun aPairingScreenWithANetworkEndpointRoundTrips() {
        assertEquals(AppScreen.Pairing(fullUrl), roundTrip(AppScreen.Pairing(fullUrl)))
    }

    @Test
    fun aPairingScreenWithoutAnyEndpointRoundTrips() {
        val bleOnly = fullUrl.copy(port = null, ipv4 = null, ipv6 = null)

        assertEquals(AppScreen.Pairing(bleOnly), roundTrip(AppScreen.Pairing(bleOnly)))
    }

    @Test
    fun aPairingScreenWithOnlyAnIpv6EndpointRoundTrips() {
        val ipv6Only = fullUrl.copy(port = 40000, ipv4 = null, ipv6 = "fd00::1")

        assertEquals(AppScreen.Pairing(ipv6Only), roundTrip(AppScreen.Pairing(ipv6Only)))
    }

    @Test
    fun theSavedFormOmitsPairingSecrets() {
        val saved = save(AppScreen.Pairing(fullUrl)) as List<*>

        assertEquals(2, saved.size)
        assertEquals("pairing", saved[0])
        val serialized = saved.joinToString("|")
        assertFalse(serialized.contains(fullUrl.pairingPsk))
        assertFalse(serialized.contains(fullUrl.sessionId))
        assertFalse(serialized.contains(fullUrl.publicKey))
        assertTrue((saved[1] as String).isNotBlank())
    }

    @Test
    fun everyOtherScreenRoundTrips() {
        val screens =
            listOf(AppScreen.Home, AppScreen.Scanner, AppScreen.DeviceList, AppScreen.Settings)

        for (screen in screens) {
            assertEquals(screen, roundTrip(screen))
        }
    }

    @Test
    fun clearedOrMissingTokenFallsBackToHome() {
        val saved = save(AppScreen.Pairing(fullUrl))!!
        AppScreenSaver.clearInMemoryTokensForTest()

        assertEquals(AppScreen.Home, AppScreenSaver.restore(saved))
        assertEquals(AppScreen.Home, AppScreenSaver.restore(listOf("pairing")))
    }

    @Test
    fun savingNewPairingScreenEvictsPreviousToken() {
        val firstSaved = save(AppScreen.Pairing(fullUrl))!!
        val secondUrl = fullUrl.copy(sessionId = "ffeeddccbbaa99887766554433221100")
        val secondSaved = save(AppScreen.Pairing(secondUrl))!!

        assertEquals(AppScreen.Home, AppScreenSaver.restore(firstSaved))
        assertEquals(AppScreen.Pairing(secondUrl), AppScreenSaver.restore(secondSaved))
    }
}
