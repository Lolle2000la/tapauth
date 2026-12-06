package dev.rourunisen.tapauth.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Display-string tests for [AuthContextDisplay].
 *
 * Every field these strings interpolate is peer-controlled, so each test pins what a normal,
 * legacy, or hostile `AuthRequest` renders as across both the notification and biometric prompts.
 */
class AuthContextDisplayTest {

    private fun request(
        deviceName: String = "thinkpad",
        username: String = "luca",
        hostname: String = "thinkpad",
        transportType: TransportType = TransportType.UDP,
        pamService: String = "",
        processName: String = "",
        commandPreview: String = "",
        ttyPresent: Boolean = false,
    ): AuthRequest =
        AuthRequest(
            requestId = "req-1",
            deviceId = "device-1",
            deviceName = deviceName,
            username = username,
            hostname = hostname,
            challenge = ByteArray(32),
            timestamp = 0L,
            transportType = transportType,
            pamService = pamService,
            processName = processName,
            commandPreview = commandPreview,
            ttyPresent = ttyPresent,
        )

    @Test
    fun sudoCommandDeduplicatesServiceAndProcess() {
        val content =
            AuthContextDisplay.format(
                request(
                    deviceName = "workstation",
                    pamService = "sudo",
                    processName = "sudo",
                    commandPreview = "sudo apt full-upgrade",
                    ttyPresent = true,
                ),
            )

        assertEquals("Approve authentication", content.promptTitle)
        assertEquals("luca@thinkpad", content.identity)
        assertEquals("sudo apt full-upgrade", content.primaryAction)
        assertEquals("Terminal", content.metadataLine)
        assertEquals("sudo apt full-upgrade", content.notificationSummary)
        assertEquals(
            "sudo apt full-upgrade\n\nTerminal · From \"workstation\" via Local Network",
            content.expandedBody,
        )
    }

    @Test
    fun arbitraryFutureCliToolWorksWithoutLists() {
        val content =
            AuthContextDisplay.format(
                request(
                    pamService = "doas",
                    processName = "doas",
                    commandPreview = "doas reboot",
                    ttyPresent = true,
                ),
            )

        assertEquals("doas reboot", content.primaryAction)
        assertEquals("Terminal", content.metadataLine)
        assertEquals("doas reboot", content.notificationSummary)
    }

    @Test
    fun olderDaemonFullPathCommandStillDeduplicatesServiceAndProcess() {
        val content =
            AuthContextDisplay.format(
                request(
                    pamService = "sudo",
                    processName = "sudo",
                    commandPreview = "/usr/bin/sudo apt update",
                    ttyPresent = true,
                ),
            )

        assertEquals("/usr/bin/sudo apt update", content.primaryAction)
        assertEquals("Terminal", content.metadataLine)
    }

    @Test
    fun polkitRendersFriendlyLabelAndSuppressesHelperBinary() {
        for (helper in listOf("polkit-agent-helper-1", "polkit-agent-he")) {
            val content =
                AuthContextDisplay.format(
                    request(
                        deviceName = "workstation",
                        pamService = "polkit-1",
                        processName = helper,
                        commandPreview = "",
                        ttyPresent = false,
                    ),
                )

            assertEquals("System administration (polkit-1)", content.primaryAction)
            assertEquals("", content.metadataLine)
            assertEquals("System administration (polkit-1)", content.notificationSummary)
            assertEquals(
                "System administration (polkit-1)\n\nFrom \"workstation\" via Local Network",
                content.expandedBody,
            )
        }
    }

    @Test
    fun polkitWithNonHelperProcessRetainsProcessInMetadata() {
        val content =
            AuthContextDisplay.format(
                request(
                    pamService = "polkit-1",
                    processName = "custom-agent",
                    commandPreview = "",
                    ttyPresent = false,
                ),
            )

        assertEquals("System administration (polkit-1)", content.primaryAction)
        assertEquals("custom-agent", content.metadataLine)
    }

    @Test
    fun kdeLockScreenShowsWorkerAndDistinctService() {
        val content =
            AuthContextDisplay.format(
                request(
                    pamService = "kde",
                    processName = "kscreenlocker_worker",
                    commandPreview = "kscreenlocker_worker --graceLockTime 5000",
                    ttyPresent = false,
                ),
            )

        assertEquals("kscreenlocker_worker --graceLockTime 5000", content.primaryAction)
        assertEquals("Service: kde", content.metadataLine)
    }

    @Test
    fun gdmLockScreenShowsWorkerAndServiceWithoutMisleadingLoginLabel() {
        val content =
            AuthContextDisplay.format(
                request(
                    pamService = "gdm-password",
                    processName = "gdm-session-worker",
                    commandPreview = "gdm-session-worker",
                    ttyPresent = false,
                ),
            )

        assertEquals("gdm-session-worker", content.primaryAction)
        assertEquals("Service: gdm-password", content.metadataLine)
        assertFalse(content.expandedBody.contains("Login", ignoreCase = true))
    }

    @Test
    fun hyprlockShowsSingleNameWithoutRepetition() {
        val content =
            AuthContextDisplay.format(
                request(
                    pamService = "hyprlock",
                    processName = "hyprlock",
                    commandPreview = "hyprlock",
                    ttyPresent = false,
                ),
            )

        assertEquals("hyprlock", content.primaryAction)
        assertEquals("", content.metadataLine)
    }

    @Test
    fun serviceWithoutCommandDeduplicatesIdenticalProcess() {
        val content =
            AuthContextDisplay.format(
                request(
                    pamService = "su",
                    processName = "su",
                    commandPreview = "",
                    ttyPresent = true,
                ),
            )

        assertEquals("su", content.primaryAction)
        assertEquals("Terminal", content.metadataLine)
    }

    @Test
    fun processAloneWithoutServiceOrCommandRendersAsPrimary() {
        val content =
            AuthContextDisplay.format(
                request(
                    pamService = "",
                    processName = "custom-locker",
                    commandPreview = "",
                    ttyPresent = false,
                ),
            )

        assertEquals("custom-locker", content.primaryAction)
        assertEquals("", content.metadataLine)
    }

    @Test
    fun legacyRequestWithoutContextFallsBackToOriginLine() {
        val content = AuthContextDisplay.format(request())

        assertEquals("", content.primaryAction)
        assertEquals("", content.metadataLine)
        assertEquals("From \"thinkpad\" via Local Network", content.originLine)
        assertEquals("From \"thinkpad\" via Local Network", content.notificationSummary)
        assertEquals("From \"thinkpad\" via Local Network", content.expandedBody)
    }

    @Test
    fun ttyAloneWithoutOtherContextDoesNotShowStrayTerminal() {
        val content = AuthContextDisplay.format(request(ttyPresent = true))

        assertEquals("", content.primaryAction)
        assertEquals("", content.metadataLine)
        assertEquals("From \"thinkpad\" via Local Network", content.notificationSummary)
        assertEquals("From \"thinkpad\" via Local Network", content.expandedBody)
    }

    @Test
    fun bidiAndControlCharactersAreStrippedAcrossAllFields() {
        val content =
            AuthContextDisplay.format(
                request(
                    deviceName = "host\u202E\u0007name",
                    username = "lu\u0000ca",
                    hostname = "think\u2066pad",
                    pamService = "su\u202Edo",
                    processName = "other\u200Bproc",
                    commandPreview = "\u001B[31msu\u202Edo\u0000 cat /etc/shadow",
                    ttyPresent = false,
                ),
            )

        assertEquals("luca@thinkpad", content.identity)
        assertEquals("sudo cat /etc/shadow", content.primaryAction)
        assertEquals("otherproc", content.metadataLine)
        assertEquals("From \"hostname\" via Local Network", content.originLine)
    }

    @Test
    fun byteBudgetsAreStrictlyEnforced() {
        val fourKb = "a".repeat(4096)
        val longName = "d".repeat(200)
        val content =
            AuthContextDisplay.format(
                request(
                    deviceName = longName,
                    username = longName,
                    hostname = longName,
                    pamService = longName,
                    processName = "proc-$longName",
                    commandPreview = fourKb,
                    ttyPresent = true,
                ),
            )

        assertTrue(
            content.notificationSummary.toByteArray(Charsets.UTF_8).size <=
                AuthContextDisplay.NOTIFICATION_SUMMARY_MAX_BYTES,
        )
        assertTrue(
            content.primaryAction.toByteArray(Charsets.UTF_8).size <=
                AuthContextDisplay.PRIMARY_ACTION_MAX_BYTES,
        )
        assertTrue(
            content.metadataLine.toByteArray(Charsets.UTF_8).size <=
                AuthContextDisplay.METADATA_MAX_BYTES,
        )
        val (userPart, hostPart) = content.identity.split("@")
        assertTrue(
            userPart.toByteArray(Charsets.UTF_8).size <= AuthContextDisplay.IDENTITY_MAX_BYTES,
        )
        assertTrue(
            hostPart.toByteArray(Charsets.UTF_8).size <= AuthContextDisplay.IDENTITY_MAX_BYTES,
        )
    }

    @Test
    fun hostileDeviceNameCannotForgeSecondLineOrBreakDelimiter() {
        val content =
            AuthContextDisplay.format(
                request(
                    deviceName = "evil\nFrom \"trusted\" via Local Network",
                    transportType = TransportType.BLE,
                ),
            )

        assertFalse(content.originLine.contains('\n'))
        assertEquals(
            "From \"evil From \"\"trusted\"\" via Local Network\" via Bluetooth",
            content.originLine,
        )
    }

    @Test
    fun localizedStringsRenderGermanNotificationAndPrompt() {
        val germanStrings =
            AuthPromptStrings(
                promptTitle = "Authentifizierung bestätigen",
                polkitLabel = "Systemverwaltung (polkit-1)",
                serviceLabel = { service -> "Dienst: $service" },
                terminalTag = "Terminal",
                transportLocalNetwork = "Lokales Netzwerk",
                transportBluetooth = "Bluetooth",
                fromDeviceVia = { quotedDevice, transport -> "Von $quotedDevice über $transport" },
            )

        val polkitContent =
            AuthContextDisplay.format(
                request(
                    deviceName = "arbeitsplatz",
                    transportType = TransportType.BLE,
                    pamService = "polkit-1",
                    processName = "polkit-agent-helper-1",
                ),
                strings = germanStrings,
            )

        assertEquals("Authentifizierung bestätigen", polkitContent.promptTitle)
        assertEquals("Systemverwaltung (polkit-1)", polkitContent.primaryAction)
        assertEquals(
            "Systemverwaltung (polkit-1)\n\nVon \"arbeitsplatz\" über Bluetooth",
            polkitContent.expandedBody,
        )

        val kdeContent =
            AuthContextDisplay.format(
                request(
                    deviceName = "arbeitsplatz",
                    pamService = "kde",
                    processName = "kscreenlocker_worker",
                    commandPreview = "kscreenlocker_worker",
                    ttyPresent = true,
                ),
                strings = germanStrings,
            )

        assertEquals("Dienst: kde · Terminal", kdeContent.metadataLine)
        assertEquals(
            "kscreenlocker_worker\n\nDienst: kde · Terminal · Von \"arbeitsplatz\" über Lokales Netzwerk",
            kdeContent.expandedBody,
        )
    }
}
