package kotlinxmlsigner.internal.as4

/** Only the undecoded URI components used by ebMS metadata and payload checks. */
internal data class As4Uri(
    val scheme: String?,
    val rawSchemeSpecificPart: String?,
    val rawFragment: String?,
    val isAbsolute: Boolean,
)
