package dev.rourunisen.tapauth.data

/**
 * Display strings built from an [AuthRequest] for the notification and both biometric prompts.
 *
 * Every input string here is untrusted except `actionKindLabel`: `commandPreview`, `processName`
 * and `pamService` come from the Client's signed-but-peer-chosen context, and `deviceName` is the
 * peer-chosen `client_hostname` from the provision payload, persisted verbatim at pairing time.
 * Each of those is therefore re-sanitized with [ContextSanitizer] before it is rendered, so a
 * Client cannot inject terminal escapes, bidi overrides or additional prompt lines.
 * `actionKindLabel` is the phone's own localizable text for [AuthRequest.actionKind]
 * ([ActionKind.labelRes]), resolved by the caller against its `Context`; sanitizing it anyway only
 * keeps the join rules uniform.
 *
 * Pure Kotlin (no Android types) so the strings are reachable from JVM unit tests.
 */
object AuthContextDisplay {

    /** Byte budget for the secondary context line under the notification header. */
    const val CONTEXT_LINE_MAX_BYTES = 128

    /** Byte budget for the context paragraph inside the biometric prompt. */
    const val PROMPT_CONTEXT_MAX_BYTES = 256

    /** Byte budget for each identity string (`deviceName`, `username`, `hostname`). */
    const val IDENTITY_MAX_BYTES = 64

    private const val TTY_TAG = "tty"
    private const val CONTEXT_SEPARATOR = " · "

    /** Delimiter wrapped around the untrusted device name in the prompt's device line. */
    private const val NAME_DELIMITER = "\""

    /**
     * Secondary context line rendered under the primary `username@hostname` header (§3.3).
     *
     * Parts appear in a fixed order: [actionKindLabel] first (the phone's own words for what is
     * being approved), then the Client's `command_preview` when present, then `pam_service`, then
     * `process_name`. Service and process are always included, not only when the command is missing
     * — they are exactly the context that says *who* is asking when a command line is absent, and
     * the command alone never did.
     *
     * The Client's `command_preview`/`process_name`/`pam_service` are untrusted, so every part is
     * re-sanitized with [ContextSanitizer] here and the assembled line is sanitized again — that
     * bounds the whole line to [CONTEXT_LINE_MAX_BYTES] and re-adds the end ellipsis after the
     * join. Because that budget is smaller than [PROMPT_CONTEXT_MAX_BYTES], a long command can
     * truncate service/process out of this one line; they still appear in the prompt, which is
     * where the room is.
     *
     * The `tty` indicator is prepended so truncation cannot hide it. Returns "" only when there is
     * nothing to show at all (no label and no Client context), in which case the caller renders
     * nothing extra.
     */
    fun contextLine(request: AuthRequest, actionKindLabel: String): String =
        contextLine(request, actionKindLabel, CONTEXT_LINE_MAX_BYTES)

    private fun contextLine(request: AuthRequest, actionKindLabel: String, maxBytes: Int): String {
        val kind = ContextSanitizer.sanitize(actionKindLabel, maxBytes)
        val command = ContextSanitizer.sanitize(request.commandPreview, maxBytes)
        val pamService = ContextSanitizer.sanitize(request.pamService)
        val processName = ContextSanitizer.sanitize(request.processName)
        val parts = ArrayList<String>(4)
        if (kind.isNotEmpty()) parts.add(kind)
        if (command.isNotEmpty()) parts.add(command)
        if (pamService.isNotEmpty()) parts.add(pamService)
        if (processName.isNotEmpty()) parts.add(processName)
        if (parts.isEmpty()) return ""
        if (request.ttyPresent) parts.add(0, TTY_TAG)
        return ContextSanitizer.sanitize(parts.joinToString(CONTEXT_SEPARATOR), maxBytes)
    }

    /**
     * Description shown by both biometric prompts: one sanitized context paragraph followed by the
     * device/transport line that was already there. Both the in-app prompt and the
     * notification-launched one render exactly this string, so they cannot drift apart.
     *
     * The paragraph is the same ordered line as [contextLine] but bounded to
     * [PROMPT_CONTEXT_MAX_BYTES] instead of [CONTEXT_LINE_MAX_BYTES], so service and process that a
     * long command pushed out of the notification still show up here.
     *
     * [AuthRequest.deviceName] is the peer-chosen hostname persisted at pairing time, so it is
     * sanitized (and byte-bounded) here rather than trusted.
     */
    fun promptDescription(request: AuthRequest, actionKindLabel: String): String {
        val deviceName = ContextSanitizer.sanitize(request.deviceName, IDENTITY_MAX_BYTES)
        val deviceLine =
            "From device: ${delimitName(deviceName)} via ${request.transportType.displayName}"
        val contextText = contextLine(request, actionKindLabel, PROMPT_CONTEXT_MAX_BYTES)
        return if (contextText.isEmpty()) deviceLine else "$contextText\n\n$deviceLine"
    }

    /**
     * Wrap the untrusted [name] in [NAME_DELIMITER], doubling any delimiter it contains.
     *
     * The sanitizer collapses whitespace, so a peer-chosen name such as `"evil From device:
     * admin-phone"` reaches the prompt with a whitespace-delimited copy of the trusted `From
     * device:` label inside the value — on one line it then reads as a second device claim rather
     * than as one odd name. The delimiters mark where the trusted part of the line ends and the
     * peer's value begins; doubling an inner delimiter (the CSV/OCaml convention) keeps that
     * boundary the only un-doubled pair, so a name cannot close it early either.
     */
    private fun delimitName(name: String): String =
        NAME_DELIMITER +
            name.replace(NAME_DELIMITER, NAME_DELIMITER + NAME_DELIMITER) +
            NAME_DELIMITER
}
