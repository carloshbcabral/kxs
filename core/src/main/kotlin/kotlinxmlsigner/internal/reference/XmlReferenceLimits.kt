package kotlinxmlsigner.internal.reference

/** Internal per-operation accounting; independent of public XML/parser budgets. */
internal data class XmlReferenceLimits(
    val maxUriUtf8Bytes: Int = 16_384,
    val maxIdValueUtf8Bytes: Int = 4_096,
    val maxIdClaims: Int = 100_000,
    val maxSelectionAtoms: Int = 100_000,
    val maxSelectionVisits: Int = 4_000_000,
    val maxNamespaceVisits: Int = 1_000_000,
    val maxRegistryEntries: Int = 128,
) {
    init {
        require(maxUriUtf8Bytes >= 0) { "maxUriUtf8Bytes must be non-negative." }
        require(maxIdValueUtf8Bytes >= 0) { "maxIdValueUtf8Bytes must be non-negative." }
        require(maxIdClaims >= 0) { "maxIdClaims must be non-negative." }
        require(maxSelectionAtoms >= 0) { "maxSelectionAtoms must be non-negative." }
        require(maxSelectionVisits >= 0) { "maxSelectionVisits must be non-negative." }
        require(maxNamespaceVisits >= 0) { "maxNamespaceVisits must be non-negative." }
        require(maxRegistryEntries >= 0) { "maxRegistryEntries must be non-negative." }
    }
}

/** Measures before buffer allocation and rejects malformed UTF-16 rather than replacing it. */
internal object XmlReferenceText {
    private const val ASCII_MAX: Int = 0x7F
    private const val TWO_BYTE_MAX: Int = 0x7FF
    private const val BMP_MAX: Int = 0xFFFF
    private const val THREE_BYTES: Int = 3
    private const val FOUR_BYTES: Int = 4

    fun measure(
        text: String,
        maximum: Int,
        limitReason: XmlReferenceRejection,
        invalidReason: XmlReferenceRejection,
        checkpoint: () -> Unit,
    ): Int {
        var bytes = 0
        var index = 0
        while (index < text.length) {
            checkpoint()
            val character = text[index]
            val isMissingPair =
                character.isHighSurrogate() &&
                    (index + 1 == text.length || !text[index + 1].isLowSurrogate())
            if (character.isLowSurrogate() || isMissingPair) {
                rejectReference(invalidReason)
            }
            val scalar = text.codePointAt(index)
            val width =
                when {
                    scalar <= ASCII_MAX -> 1
                    scalar <= TWO_BYTE_MAX -> 2
                    scalar <= BMP_MAX -> THREE_BYTES
                    else -> FOUR_BYTES
                }
            if (width > maximum - bytes) rejectReference(limitReason)
            bytes += width
            index += Character.charCount(scalar)
        }
        return bytes
    }
}
