package dev.rourunisen.tapauth.data

import dev.rourunisen.tapauth.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Display-string tests for [AuthContextDisplay].
 *
 * Every field these strings interpolate is peer-controlled, so each test pins what a hostile or
 * simply odd `AuthRequest` renders as. All values are asserted exactly: a broken sanitization path
 * or a changed part order must fail here rather than reach a prompt.
 *
 * The action-kind labels are passed in as plain strings because resolving one needs an Android
 * `Context`; the ids are pinned separately by [everyActionKindMapsToItsOwnLabelResource]. The
 * literals below are the English source strings of `res/values/strings.xml`.
 */
class AuthContextDisplayTest {

    private fun request(
        deviceName: String = "thinkpad",
        pamService: String = "",
        processName: String = "",
        commandPreview: String = "",
        ttyPresent: Boolean = false,
        actionKind: ActionKind = ActionKind.UNSPECIFIED,
    ): AuthRequest =
        AuthRequest(
            requestId = "req-1",
            deviceId = "device-1",
            deviceName = deviceName,
            username = "luca",
            hostname = "thinkpad",
            challenge = ByteArray(32),
            timestamp = 0L,
            transportType = TransportType.UDP,
            pamService = pamService,
            processName = processName,
            commandPreview = commandPreview,
            ttyPresent = ttyPresent,
            actionKind = actionKind,
        )

    @Test
    fun kindCommandServiceAndProcessAreAllShown() {
        val line =
            AuthContextDisplay.contextLine(
                request(
                    pamService = "sudo",
                    processName = "apt",
                    commandPreview = "sudo apt install cowsay",
                    actionKind = ActionKind.SUDO,
                ),
                "Administrator command",
            )

        // The command no longer replaces the service/process: all four parts are joined in order.
        assertEquals("Administrator command · sudo apt install cowsay · sudo · apt", line)
        assertTrue(line.contains(" · sudo"))
        assertTrue(line.contains(" · apt"))
    }

    @Test
    fun showsKindServiceAndProcessWithoutACommandLine() {
        val line =
            AuthContextDisplay.contextLine(
                request(
                    pamService = "sshd",
                    processName = "sshd-session",
                    actionKind = ActionKind.REMOTE,
                ),
                "Remote login",
            )

        assertEquals("Remote login · sshd · sshd-session", line)
    }

    @Test
    fun polkitRequestWithBlankedCommandStillShowsKindServiceAndProcess() {
        // The shape the daemon sends for a PolKit prompt: the helper's argv is blanked, so there is
        // no command preview and the service/process are the only caller context there is.
        val line =
            AuthContextDisplay.contextLine(
                request(
                    pamService = "polkit-1",
                    processName = "polkit-agent-helper-1",
                    commandPreview = "",
                    actionKind = ActionKind.POLKIT,
                ),
                "System policy prompt",
            )

        assertEquals("System policy prompt · polkit-1 · polkit-agent-helper-1", line)
    }

    @Test
    fun showsKindAndProcessWhenServiceIsMissing() {
        assertEquals(
            "Unlock screen · gnome-shell",
            AuthContextDisplay.contextLine(
                request(processName = "gnome-shell", actionKind = ActionKind.SCREEN_UNLOCK),
                "Unlock screen",
            ),
        )
    }

    @Test
    fun rendersNothingWhenTheClientSentNoContextAndNoLabel() {
        // Only reachable with a blank label: in production the kind label is always present, so the
        // caller always has a row to show.
        assertEquals("", AuthContextDisplay.contextLine(request(), ""))
    }

    @Test
    fun ttyAloneRendersNothing() {
        // A bare `tty_present` with no other context is not information worth a line, so the
        // caller hides the row instead of showing a lone "tty".
        assertEquals("", AuthContextDisplay.contextLine(request(ttyPresent = true), ""))
    }

    @Test
    fun ttyIsPrefixedToTheCommandLine() {
        val line =
            AuthContextDisplay.contextLine(
                request(commandPreview = "sudo -i", ttyPresent = true),
                "",
            )

        assertEquals("tty · sudo -i", line)
    }

    @Test
    fun bidiAndControlCharactersAreStrippedFromTheCommandLine() {
        val line =
            AuthContextDisplay.contextLine(request(commandPreview = "ec\u202Eho\u0000 hi"), "")

        assertEquals("echo hi", line)
        assertFalse(line.contains('\u202E'))
        assertFalse(line.contains('\u0000'))
    }

    @Test
    fun bidiAndControlCharactersAreStrippedFromServiceAndProcess() {
        val line =
            AuthContextDisplay.contextLine(
                request(pamService = "su\u202Edo", processName = "vi\u2066m\tz"),
                "",
            )

        // U+202E/U+2066 are in the forbidden set and are dropped; the tab is whitespace, which the
        // sanitizer tests first, so it collapses to one ASCII space instead of being deleted.
        assertEquals("sudo · vim z", line)
        assertFalse(line.contains('\u202E'))
        assertFalse(line.contains('\u2066'))
    }

    @Test
    fun fourKilobyteCommandIsBoundedToTheByteBudget() {
        val line = AuthContextDisplay.contextLine(request(commandPreview = "a".repeat(4096)), "")

        val bytes = line.toByteArray(Charsets.UTF_8)
        assertEquals(AuthContextDisplay.CONTEXT_LINE_MAX_BYTES, bytes.size)
        assertTrue(line.endsWith("\u2026"))
    }

    @Test
    fun longCommandPushesServiceIntoThePromptInsteadOfHidingIt() {
        val authRequest =
            request(
                pamService = "sudo",
                processName = "apt",
                commandPreview = "x".repeat(120),
                actionKind = ActionKind.SUDO,
            )
        val label = "Administrator command"

        // The kind and the command fill the notification line, so the service/process are truncated
        // out of it ...
        val notificationLine = AuthContextDisplay.contextLine(authRequest, label)
        assertEquals(
            AuthContextDisplay.CONTEXT_LINE_MAX_BYTES,
            notificationLine.toByteArray(Charsets.UTF_8).size,
        )
        assertFalse(notificationLine.contains("sudo"))

        // ... but the prompt has the larger budget, so they are still shown there.
        assertEquals(
            "Administrator command · ${"x".repeat(120)} · sudo · apt" +
                "\n\nFrom device: \"thinkpad\" via Local Network",
            AuthContextDisplay.promptDescription(authRequest, label),
        )
    }

    @Test
    fun maximalCommandStaysWithinBothBudgets() {
        val authRequest =
            request(
                pamService = "sudo",
                processName = "sudo",
                commandPreview = "c".repeat(4096),
                actionKind = ActionKind.SUDO,
            )
        val label = "Administrator command"

        val notificationLine = AuthContextDisplay.contextLine(authRequest, label)
        assertEquals(
            AuthContextDisplay.CONTEXT_LINE_MAX_BYTES,
            notificationLine.toByteArray(Charsets.UTF_8).size,
        )
        assertTrue(notificationLine.startsWith("Administrator command · "))

        val paragraph =
            AuthContextDisplay.promptDescription(authRequest, label).substringBefore("\n\n")
        assertEquals(
            AuthContextDisplay.PROMPT_CONTEXT_MAX_BYTES,
            paragraph.toByteArray(Charsets.UTF_8).size,
        )
    }

    @Test
    fun everyActionKindMapsToItsOwnLabelResource() {
        assertEquals(R.string.action_kind_unspecified, ActionKind.UNSPECIFIED.labelRes())
        assertEquals(R.string.action_kind_other, ActionKind.OTHER.labelRes())
        assertEquals(R.string.action_kind_sudo, ActionKind.SUDO.labelRes())
        assertEquals(R.string.action_kind_su, ActionKind.SU.labelRes())
        assertEquals(R.string.action_kind_remote, ActionKind.REMOTE.labelRes())
        assertEquals(R.string.action_kind_login, ActionKind.LOGIN.labelRes())
        assertEquals(R.string.action_kind_screen_unlock, ActionKind.SCREEN_UNLOCK.labelRes())
        assertEquals(R.string.action_kind_polkit, ActionKind.POLKIT.labelRes())
        // No two constants share a resource, so a copy-paste slip in the mapping cannot hide.
        assertEquals(
            ActionKind.entries.size,
            ActionKind.entries.map { it.labelRes() }.toSet().size,
        )
    }

    @Test
    fun unknownWireCodeRendersTheNeutralLabel() {
        val kind = ActionKind.fromWire(99)

        assertEquals(ActionKind.UNSPECIFIED, kind)
        assertEquals(R.string.action_kind_unspecified, kind.labelRes())

        val line = AuthContextDisplay.contextLine(request(actionKind = kind), "Authentication")

        assertEquals("Authentication", line)
        assertTrue(line.isNotBlank())
    }

    @Test
    fun promptDescriptionSanitizesThePeerChosenDeviceName() {
        val description =
            AuthContextDisplay.promptDescription(
                request(deviceName = "evil\u202Epad\nPhone"),
                "",
            )

        // The bidi override is dropped and the newline is whitespace, so it collapses to one space.
        assertEquals("From device: \"evilpad Phone\" via Local Network", description)
        assertFalse(description.contains('\n'))
        assertFalse(description.contains('\u202E'))
    }

    @Test
    fun newlineInDeviceNameCannotForgeASecondLine() {
        val description =
            AuthContextDisplay.promptDescription(
                request(deviceName = "evil\nFrom device: admin-phone via Bluetooth"),
                "",
            )

        // A single line: the embedded newline is whitespace and collapses to one space, so the
        // forged claim joins the real line instead of appearing as a second "From device:"
        // paragraph. The delimiter added around the peer-chosen name is what keeps it readable as
        // one odd name rather than as a second device claim, now that whitespace no longer welds
        // the forged label onto the preceding word.
        assertEquals(1, description.lines().size)
        assertEquals(
            "From device: \"evil From device: admin-phone via Bluetooth\" via Local Network",
            description,
        )
    }

    @Test
    fun quoteInDeviceNameCannotCloseTheNameDelimiter() {
        val description =
            AuthContextDisplay.promptDescription(
                request(deviceName = "pad\" via Bluetooth \"evil"),
                "",
            )

        // The display doubles the delimiters the peer supplied, so the only un-doubled pair is the
        // one the display itself added: a name cannot end the quoted value early and pass its own
        // text off as the trusted "via <transport>" suffix.
        assertEquals(
            "From device: \"pad\"\" via Bluetooth \"\"evil\" via Local Network",
            description,
        )
    }

    @Test
    fun promptDescriptionIsContextThenDeviceLine() {
        val description =
            AuthContextDisplay.promptDescription(
                request(
                    deviceName = "thinkpad",
                    commandPreview = "sudo systemctl restart tapauthd",
                    actionKind = ActionKind.SUDO,
                ),
                "Administrator command",
            )

        assertEquals(
            "Administrator command · sudo systemctl restart tapauthd\n\n" +
                "From device: \"thinkpad\" via Local Network",
            description,
        )
    }

    @Test
    fun promptContextParagraphIsBoundedToThePromptBudget() {
        val description =
            AuthContextDisplay.promptDescription(request(commandPreview = "b".repeat(4096)), "")

        val contextParagraph = description.substringBefore("\n\n")
        assertEquals(
            AuthContextDisplay.PROMPT_CONTEXT_MAX_BYTES,
            contextParagraph.toByteArray(Charsets.UTF_8).size,
        )
        assertTrue(description.endsWith("\n\nFrom device: \"thinkpad\" via Local Network"))
    }
}
