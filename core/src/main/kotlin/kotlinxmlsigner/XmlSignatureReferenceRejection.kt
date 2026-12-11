package kotlinxmlsigner

/** Closed mirror of existing reference, identity and selection rejection categories. */
public enum class XmlSignatureReferenceRejection {
    /** An ID value is invalid. */
    INVALID_ID,
    /** More than one source claim has the same ID value. */
    DUPLICATE_ID,
    /** The explicit ID policy is invalid. */
    INVALID_ID_POLICY,
    /** An ID name, value or claim budget was exceeded. */
    ID_LIMIT,
    /** A reference URI budget was exceeded. */
    REFERENCE_LIMIT,
    /** A selection atom or work budget was exceeded. */
    SELECTION_LIMIT,
    /** An internal identity belongs to another snapshot. */
    FOREIGN_SNAPSHOT,
    /** An internal identity is invalid in its snapshot. */
    INVALID_KEY,
    /** The reference syntax is malformed. */
    MALFORMED_REFERENCE,
    /** The reference syntax or resource kind is unsupported. */
    UNSUPPORTED_REFERENCE,
    /** The required admitted reference or explicit external resource was unresolved. */
    UNRESOLVED_REFERENCE,
    /** Required reference evaluation context was absent. */
    MISSING_REFERENCE_CONTEXT,
    /** A required source location, QName or exact detached resource URI did not match. */
    LOCATION_MISMATCH,
    /** The enveloped transform did not have its required owning context. */
    INVALID_TRANSFORM_CONTEXT,
}
