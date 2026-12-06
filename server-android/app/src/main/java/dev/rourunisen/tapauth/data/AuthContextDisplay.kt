package dev.rourunisen.tapauth.data

import android.content.Context
import dev.rourunisen.tapauth.R

/**
 * Localized strings used to render authentication notifications and biometric prompts.
 *
 * Kept decoupled from [Context] inside [AuthContextDisplay.format] so formatting logic is directly
 * testable on the JVM without Robolectric.
 */
data class AuthPromptStrings(
    val promptTitle: String,
    val polkitLabel: String,
    val serviceLabel: (String) -> String,
    val terminalTag: String,
    val transportLocalNetwork: String,
    val transportBluetooth: String,
    val fromDeviceVia: (quotedDevice: String, transport: String) -> String,
) {
    companion object {
        val ENGLISH_DEFAULTS =
            AuthPromptStrings(
                promptTitle = "Approve authentication",
                polkitLabel = "System administration (polkit-1)",
                serviceLabel = { service -> "Service: $service" },
                terminalTag = "Terminal",
                transportLocalNetwork = "Local Network",
                transportBluetooth = "Bluetooth",
                fromDeviceVia = { quotedDevice, transport -> "From $quotedDevice via $transport" },
            )

        fun from(context: Context): AuthPromptStrings =
            AuthPromptStrings(
                promptTitle = context.getString(R.string.auth_prompt_title),
                polkitLabel = context.getString(R.string.auth_context_polkit),
                serviceLabel = { service ->
                    context.getString(R.string.auth_context_service, service)
                },
                terminalTag = context.getString(R.string.auth_context_terminal),
                transportLocalNetwork = context.getString(R.string.auth_transport_local_network),
                transportBluetooth = context.getString(R.string.auth_transport_bluetooth),
                fromDeviceVia = { quotedDevice, transport ->
                    context.getString(R.string.auth_from_device_via, quotedDevice, transport)
                },
            )
    }
}

/**
 * Unified presentation model shared by the notification and both biometric prompts so collapsed
 * notifications, expanded notifications, and biometric sheets stay consistent and non-redundant.
 */
data class AuthPromptContent(
    val identity: String,
    val promptTitle: String,
    val primaryAction: String,
    val metadataLine: String,
    val originLine: String,
    val notificationSummary: String,
    val expandedBody: String,
)

/**
 * Builds sanitized, data-driven display strings from an [AuthRequest] without hardcoded PAM or
 * process classification lists.
 *
 * Every input string here is untrusted: `commandPreview`, `processName`, `pamService`, `username`,
 * and `hostname` come from the Client's signed-but-peer-chosen context, and `deviceName` is the
 * peer-chosen `client_hostname` persisted at pairing time. Each field is sanitized with
 * [ContextSanitizer] before assembly so a Client cannot inject terminal escapes, bidi overrides, or
 * additional prompt lines.
 */
object AuthContextDisplay {

    const val NOTIFICATION_SUMMARY_MAX_BYTES = 128
    const val PRIMARY_ACTION_MAX_BYTES = 256
    const val METADATA_MAX_BYTES = 128
    const val IDENTITY_MAX_BYTES = 64

    private const val CONTEXT_SEPARATOR = " · "
    private const val NAME_DELIMITER = "\""
    private const val POLKIT_SERVICE = "polkit-1"
    private val POLKIT_HELPER_NAMES = setOf("polkit-agent-helper-1", "polkit-agent-he")

    fun format(
        request: AuthRequest,
        strings: AuthPromptStrings = AuthPromptStrings.ENGLISH_DEFAULTS,
    ): AuthPromptContent {
        val username = ContextSanitizer.sanitize(request.username, IDENTITY_MAX_BYTES)
        val hostname = ContextSanitizer.sanitize(request.hostname, IDENTITY_MAX_BYTES)
        val identity = "$username@$hostname"

        val deviceName = ContextSanitizer.sanitize(request.deviceName, IDENTITY_MAX_BYTES)
        val transportLabel =
            when (request.transportType) {
                TransportType.UDP -> strings.transportLocalNetwork
                TransportType.BLE -> strings.transportBluetooth
            }
        val originLine = strings.fromDeviceVia(delimitName(deviceName), transportLabel)

        val command = ContextSanitizer.sanitize(request.commandPreview, PRIMARY_ACTION_MAX_BYTES)
        val pamService = ContextSanitizer.sanitize(request.pamService, IDENTITY_MAX_BYTES)
        val processName = ContextSanitizer.sanitize(request.processName, IDENTITY_MAX_BYTES)

        val primaryAction: String
        val primaryToken: String
        when {
            command.isNotEmpty() -> {
                primaryAction = command
                primaryToken = command.substringBefore(' ')
            }
            pamService.equals(POLKIT_SERVICE, ignoreCase = true) -> {
                primaryAction =
                    ContextSanitizer.sanitize(strings.polkitLabel, PRIMARY_ACTION_MAX_BYTES)
                primaryToken = POLKIT_SERVICE
            }
            pamService.isNotEmpty() -> {
                primaryAction = pamService
                primaryToken = pamService
            }
            processName.isNotEmpty() -> {
                primaryAction = processName
                primaryToken = processName
            }
            else -> {
                primaryAction = ""
                primaryToken = ""
            }
        }

        val metadataLine =
            if (primaryAction.isEmpty()) {
                ""
            } else {
                buildMetadataLine(
                    command = command,
                    pamService = pamService,
                    processName = processName,
                    primaryToken = primaryToken,
                    ttyPresent = request.ttyPresent,
                    strings = strings,
                )
            }

        val notificationSummary =
            if (primaryAction.isNotEmpty()) {
                ContextSanitizer.sanitize(primaryAction, NOTIFICATION_SUMMARY_MAX_BYTES)
            } else {
                originLine
            }

        val footer =
            if (metadataLine.isNotEmpty()) {
                "$metadataLine$CONTEXT_SEPARATOR$originLine"
            } else {
                originLine
            }
        val expandedBody =
            if (primaryAction.isNotEmpty()) {
                "$primaryAction\n\n$footer"
            } else {
                originLine
            }

        return AuthPromptContent(
            identity = identity,
            promptTitle = strings.promptTitle,
            primaryAction = primaryAction,
            metadataLine = metadataLine,
            originLine = originLine,
            notificationSummary = notificationSummary,
            expandedBody = expandedBody,
        )
    }

    private fun buildMetadataLine(
        command: String,
        pamService: String,
        processName: String,
        primaryToken: String,
        ttyPresent: Boolean,
        strings: AuthPromptStrings,
    ): String {
        val isPolkitPrimary =
            command.isEmpty() && pamService.equals(POLKIT_SERVICE, ignoreCase = true)
        val primaryCmdBase = primaryToken.substringAfterLast('/')
        val parts = mutableListOf<String>()

        if (
            pamService.isNotEmpty() &&
                !isPolkitPrimary &&
                !pamService.equals(primaryToken, ignoreCase = true) &&
                !pamService.equals(primaryCmdBase, ignoreCase = true)
        ) {
            parts.add(strings.serviceLabel(pamService))
        }

        val redundantPolkitHelper =
            isPolkitPrimary && POLKIT_HELPER_NAMES.any { it.equals(processName, ignoreCase = true) }
        if (
            processName.isNotEmpty() &&
                !processName.equals(primaryToken, ignoreCase = true) &&
                !processName.equals(primaryCmdBase, ignoreCase = true) &&
                !processName.equals(pamService, ignoreCase = true) &&
                !redundantPolkitHelper
        ) {
            parts.add(processName)
        }

        if (ttyPresent) {
            parts.add(strings.terminalTag)
        }

        return if (parts.isEmpty()) {
            ""
        } else {
            ContextSanitizer.sanitize(parts.joinToString(CONTEXT_SEPARATOR), METADATA_MAX_BYTES)
        }
    }

    /**
     * Wrap the untrusted [name] in [NAME_DELIMITER], doubling any delimiter it contains.
     *
     * Doubling an inner quote (the CSV/OCaml convention) keeps the outer pair the only un-doubled
     * delimiter pair, so a peer-chosen name cannot close the quote early or forge a trusted label.
     */
    private fun delimitName(name: String): String =
        NAME_DELIMITER +
            name.replace(NAME_DELIMITER, NAME_DELIMITER + NAME_DELIMITER) +
            NAME_DELIMITER
}
