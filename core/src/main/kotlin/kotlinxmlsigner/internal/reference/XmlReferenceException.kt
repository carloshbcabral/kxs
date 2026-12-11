package kotlinxmlsigner.internal.reference

/**
 * Safe internal reference, identity and selection failures; never carries input or native causes.
 */
internal enum class XmlReferenceRejection {
    INVALID_ID,
    DUPLICATE_ID,
    INVALID_ID_POLICY,
    ID_LIMIT,
    REFERENCE_LIMIT,
    SELECTION_LIMIT,
    FOREIGN_SNAPSHOT,
    INVALID_KEY,
    MALFORMED_REFERENCE,
    UNSUPPORTED_REFERENCE,
    UNRESOLVED_REFERENCE,
    MISSING_REFERENCE_CONTEXT,
    LOCATION_MISMATCH,
    INVALID_TRANSFORM_CONTEXT,
}

internal class XmlReferenceException(val reason: XmlReferenceRejection) :
    IllegalArgumentException("XML reference rejected: ${reason.name}.")

internal fun rejectReference(reason: XmlReferenceRejection): Nothing =
    throw XmlReferenceException(reason)
