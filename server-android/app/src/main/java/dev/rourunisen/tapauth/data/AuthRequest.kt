package dev.rourunisen.tapauth.data

import android.os.Parcelable
import dev.rourunisen.tapauth.R
import kotlinx.parcelize.Parcelize

/**
 * Represents an authentication request that needs biometric approval
 *
 * The caller-context fields carry the Client's signed caller context (protocol v2: `pam_service`,
 * `process_name`, `command_preview`, `tty_present`, `action_kind`). The `pamService`, `processName`
 * and `commandPreview` strings are untrusted input: render them only after
 * [ContextSanitizer.sanitize], never raw. `ttyPresent` is a boolean, and `actionKind` is an enum
 * whose label comes from a phone-local resource, not the daemon; unknown ids map to `UNSPECIFIED`.
 */
@Parcelize
data class AuthRequest(
    val requestId: String,
    val deviceId: String,
    val deviceName: String,
    val username: String,
    val hostname: String,
    val challenge: ByteArray,
    val timestamp: Long,
    val transportType: TransportType,
    val pamService: String = "",
    val processName: String = "",
    val commandPreview: String = "",
    val ttyPresent: Boolean = false,
    val actionKind: ActionKind = ActionKind.UNSPECIFIED,
) : Parcelable {
    override fun equals(other: Any?): Boolean {
        if (this == other) return true
        if (javaClass != other?.javaClass) return false

        other as AuthRequest

        if (requestId != other.requestId) return false
        if (deviceId != other.deviceId) return false
        if (deviceName != other.deviceName) return false
        if (username != other.username) return false
        if (hostname != other.hostname) return false
        if (!challenge.contentEquals(other.challenge)) return false
        if (timestamp != other.timestamp) return false
        if (transportType != other.transportType) return false
        if (pamService != other.pamService) return false
        if (processName != other.processName) return false
        if (commandPreview != other.commandPreview) return false
        if (ttyPresent != other.ttyPresent) return false
        if (actionKind != other.actionKind) return false

        return true
    }

    override fun hashCode(): Int {
        var result = requestId.hashCode()
        result = 31 * result + deviceId.hashCode()
        result = 31 * result + deviceName.hashCode()
        result = 31 * result + username.hashCode()
        result = 31 * result + hostname.hashCode()
        result = 31 * result + challenge.contentHashCode()
        result = 31 * result + timestamp.hashCode()
        result = 31 * result + transportType.hashCode()
        result = 31 * result + pamService.hashCode()
        result = 31 * result + processName.hashCode()
        result = 31 * result + commandPreview.hashCode()
        result = 31 * result + ttyPresent.hashCode()
        result = 31 * result + actionKind.hashCode()
        return result
    }
}

enum class TransportType(val displayName: String) {
    UDP("Local Network"),
    BLE("Bluetooth"),
}

/**
 * The kind of action a request is asking to approve, as the desktop derived it.
 *
 * A display hint only, carried verbatim from the wire's `action_kind` field: it must never gate an
 * authorization decision, which stays `allowed_users` plus the user's answer on the phone, and it
 * is no more trusted than [AuthRequest.commandPreview]. [fromWire] tolerates an id this build does
 * not name, so a newer Client's request is shown as "unspecified" rather than failing to decode or
 * rendering a blank prompt.
 */
enum class ActionKind(val wireCode: Int) {
    UNSPECIFIED(0),
    OTHER(1),
    SUDO(2),
    SU(3),
    REMOTE(4),
    LOGIN(5),
    SCREEN_UNLOCK(6),
    POLKIT(7);

    /**
     * The phone's own, localizable words for this kind, resolved by the caller against its
     * `Context`.
     *
     * Only the id crosses this seam: the daemon never supplies label text, so the prompt in a
     * translated build is translated. Resolving here rather than in a UI file keeps the mapping a
     * pure JVM unit test, since `R` constants are plain ints.
     */
    fun labelRes(): Int =
        when (this) {
            UNSPECIFIED -> R.string.action_kind_unspecified
            OTHER -> R.string.action_kind_other
            SUDO -> R.string.action_kind_sudo
            SU -> R.string.action_kind_su
            REMOTE -> R.string.action_kind_remote
            LOGIN -> R.string.action_kind_login
            SCREEN_UNLOCK -> R.string.action_kind_screen_unlock
            POLKIT -> R.string.action_kind_polkit
        }

    companion object {
        /** Unknown/absent ids map to UNSPECIFIED; never throw, never return null. */
        fun fromWire(code: Int): ActionKind =
            entries.firstOrNull { it.wireCode == code } ?: UNSPECIFIED
    }
}
