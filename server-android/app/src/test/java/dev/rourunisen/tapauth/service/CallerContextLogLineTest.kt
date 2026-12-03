package dev.rourunisen.tapauth.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pins down [callerContextLogLine], the one logcat line that carries the desktop's caller context.
 *
 * The preview's content is logged only by the `e2e` build variant, so the flag is passed in
 * explicitly: `testBuildType = "e2e"` (app/build.gradle.kts) makes `BuildConfig.E2E_TESTING` true
 * in every unit test, and a test that read the constant could never see the production form.
 */
class CallerContextLogLineTest {

    @Test
    fun productionModeLogsTheLengthAndNoneOfTheArgv() {
        val argv = "/usr/bin/curl -p hunter2 --token=abc"

        val line = callerContextLogLine("sudo", "curl", "SUDO", argv, includeCommandPreview = false)

        assertEquals(
            "Auth request caller context: pamService=sudo, processName=curl, actionKind=SUDO, " +
                "commandPreview=<36 chars, E2E build only>",
            line,
        )
        assertFalse(line.contains("hunter2"))
        assertFalse(line.contains("--token=abc"))
        assertFalse(line.contains("/usr/bin/curl"))
    }

    @Test
    fun productionModeReportsAnEmptyPreviewAsZeroChars() {
        // An empty preview must still render the key, so a reader can tell "the daemon sent no
        // preview" apart from "this build never logs the field".
        assertEquals(
            "Auth request caller context: pamService=su, processName=su, actionKind=SU, " +
                "commandPreview=<0 chars, E2E build only>",
            callerContextLogLine("su", "su", "SU", "", includeCommandPreview = false),
        )
    }

    @Test
    fun productionModeCountsTheWholePreviewNotTheScrubbedPrefix() {
        // The length is the raw argv's, not the 200-character-capped scrubber output's: a
        // capped count would both understate the input and hint at its content.
        val argv = "-p hunter2 " + "x".repeat(500)

        val line = callerContextLogLine("sudo", "awk", "SUDO", argv, includeCommandPreview = false)

        assertEquals(
            "Auth request caller context: pamService=sudo, processName=awk, actionKind=SUDO, " +
                "commandPreview=<511 chars, E2E build only>",
            line,
        )
        assertFalse(line.contains("hunter2"))
    }

    @Test
    fun e2eModeLogsTheScrubbedPreviewVerbatim() {
        // scripts/test-e2e.sh greps `commandPreview=<token>` out of logcat, so the E2E form stays
        // byte-identical to what it matched before the content was gated.
        assertEquals(
            "Auth request caller context: pamService=e2e-ctx-udp, " +
                "processName=e2e-ctx-proc-udp, actionKind=OTHER, " +
                "commandPreview=/usr/local/bin/tapauth-ipc-cli --deny",
            callerContextLogLine(
                "e2e-ctx-udp",
                "e2e-ctx-proc-udp",
                "OTHER",
                "/usr/local/bin/tapauth-ipc-cli --deny",
                includeCommandPreview = true,
            ),
        )
    }

    @Test
    fun e2eModeStillScrubsNewlinesAndControlCharacters() {
        val argv = "/usr/bin/sudo\n<pam>Auth request caller context: commandPreview=forged\u0000"

        val line = callerContextLogLine("sudo", "sudo", "SUDO", argv, includeCommandPreview = true)

        assertEquals(
            "Auth request caller context: pamService=sudo, processName=sudo, actionKind=SUDO, " +
                "commandPreview=/usr/bin/sudo <pam>Auth request caller context: " +
                "commandPreview=forged ",
            line,
        )
        assertFalse(line.contains('\n'))
        assertTrue(line.none { it.code < 0x20 })
    }

    @Test
    fun actionKindIsScrubbedLikeTheOtherFields() {
        // `actionKind` is `AuthRequest.actionKind.name` at the call site, i.e. an enum name and
        // not caller text, so no peer can put a newline in it today. The parameter is still a
        // String, and an unscrubbed interpolation here would let a newline forge a second logcat
        // line ("Auth request caller context: … for an approved request"): the scrubbing is what
        // keeps one log statement one line, so it is asserted rather than assumed.
        val forged = "SUDO\nAuth request caller context: pamService=sudo, actionKind=POLKIT\u0000"

        val line =
            callerContextLogLine("sudo", "sudo", forged, "true", includeCommandPreview = false)

        assertEquals(
            "Auth request caller context: pamService=sudo, processName=sudo, " +
                "actionKind=SUDO Auth request caller context: pamService=sudo, " +
                "actionKind=POLKIT , commandPreview=<4 chars, E2E build only>",
            line,
        )
        assertFalse(line.contains('\n'))
        assertTrue(line.none { it.code < 0x20 })
    }

    @Test
    fun bothBuildFormsCarryANonEmptyActionKindToken() {
        // The prompt shows the kind in every build, and Phase 2 of scripts/test-e2e.sh greps it out
        // of the production-form line too (it is not gated on the e2e variant like the preview), so
        // the token must never render empty or be dropped from either form.
        val e2e = callerContextLogLine("sudo", "sudo", "SUDO", "x", includeCommandPreview = true)
        val production =
            callerContextLogLine("sudo", "sudo", "SUDO", "x", includeCommandPreview = false)

        assertTrue(e2e.contains("actionKind=SUDO, "))
        assertTrue(production.contains("actionKind=SUDO, "))
    }
}
