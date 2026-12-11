package kotlinxmlsigner.internal.reference

import kotlinxmlsigner.internal.xml.XmlIdConstraints
import kotlinxmlsigner.internal.xml.measureXmlUtf8Bytes

/** Internal per-operation accounting; independent of public XML/parser budgets. */
internal data class XmlReferenceLimits(
    val maxUriUtf8Bytes: Int = 16_384,
    override val maxIdValueUtf8Bytes: Int = 4_096,
    override val maxIdClaims: Int = 100_000,
    val maxSelectionAtoms: Int = 100_000,
    val maxSelectionVisits: Int = 4_000_000,
    val maxNamespaceVisits: Int = 1_000_000,
    override val maxRegistryEntries: Int = 128,
) : XmlIdConstraints {
    init {
        require(maxUriUtf8Bytes >= 0) { "maxUriUtf8Bytes must be non-negative." }
        require(maxIdValueUtf8Bytes >= 0) { "maxIdValueUtf8Bytes must be non-negative." }
        require(maxIdClaims >= 0) { "maxIdClaims must be non-negative." }
        require(maxSelectionAtoms >= 0) { "maxSelectionAtoms must be non-negative." }
        require(maxSelectionVisits >= 0) { "maxSelectionVisits must be non-negative." }
        require(maxNamespaceVisits >= 0) { "maxNamespaceVisits must be non-negative." }
        require(maxRegistryEntries >= 0) { "maxRegistryEntries must be non-negative." }
    }

    override fun rejectIdLimit(): Nothing = rejectReference(XmlReferenceRejection.ID_LIMIT)

    override fun rejectInvalidId(): Nothing = rejectReference(XmlReferenceRejection.INVALID_ID)

    override fun rejectInvalidIdPolicy(): Nothing =
        rejectReference(XmlReferenceRejection.INVALID_ID_POLICY)

    override fun rejectDuplicateId(): Nothing = rejectReference(XmlReferenceRejection.DUPLICATE_ID)
}

/** Preserves caller-selected reference failures during UTF-8 measurement. */
internal object XmlReferenceText {
    fun measure(
        text: String,
        maximum: Int,
        limitReason: XmlReferenceRejection,
        invalidReason: XmlReferenceRejection,
        checkpoint: () -> Unit,
    ): Int =
        measureXmlUtf8Bytes(
            text = text,
            maximum = maximum,
            checkpoint = checkpoint,
            rejectLimit = { rejectReference(limitReason) },
            rejectMalformed = { rejectReference(invalidReason) },
        )
}
