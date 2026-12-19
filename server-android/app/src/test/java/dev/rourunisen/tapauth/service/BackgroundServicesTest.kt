package dev.rourunisen.tapauth.service

import org.junit.Assert.assertEquals
import org.junit.Test

class BackgroundServicesTest {

    @Test
    fun disabledBleNeverStartsBleService() {
        var udpStarted = 0
        var udpStopped = 0
        var bleStarted = 0
        var bleStopped = 0

        BackgroundServices.sync(
            udpEnabled = true,
            bleEnabled = false,
            startUdp = { udpStarted++ },
            stopUdp = { udpStopped++ },
            startBle = { bleStarted++ },
            stopBle = { bleStopped++ },
        )

        assertEquals(1, udpStarted)
        assertEquals(0, udpStopped)
        assertEquals(0, bleStarted)
        assertEquals(1, bleStopped)
    }

    @Test
    fun disabledUdpNeverStartsUdpService() {
        var udpStarted = 0
        var udpStopped = 0
        var bleStarted = 0
        var bleStopped = 0

        BackgroundServices.sync(
            udpEnabled = false,
            bleEnabled = true,
            startUdp = { udpStarted++ },
            stopUdp = { udpStopped++ },
            startBle = { bleStarted++ },
            stopBle = { bleStopped++ },
        )

        assertEquals(0, udpStarted)
        assertEquals(1, udpStopped)
        assertEquals(1, bleStarted)
        assertEquals(0, bleStopped)
    }

    @Test
    fun missingLocalNetworkPermissionStopsUdpEvenWhenEnabled() {
        var udpStarted = 0
        var udpStopped = 0
        var bleStarted = 0
        var bleStopped = 0

        BackgroundServices.sync(
            udpEnabled = true,
            bleEnabled = true,
            localNetworkGranted = false,
            startUdp = { udpStarted++ },
            stopUdp = { udpStopped++ },
            startBle = { bleStarted++ },
            stopBle = { bleStopped++ },
        )

        assertEquals(0, udpStarted)
        assertEquals(1, udpStopped)
        assertEquals(1, bleStarted)
        assertEquals(0, bleStopped)
    }
}
