package kotlinxmlsigner

/** Closed receipt construction/inspection failures; no partial admitted projection is returned. */
public enum class XmlSignatureReceiptRejection {
    /** Receipt records or provenance exceed the retained event budget. */
    EVENT_LIMIT,
    /** Retained receipt or a coalesced inspection value exceeds the text budget. */
    TEXT_LIMIT,
    /** Receipt construction or a fresh individual query exceeds its work budget. */
    WORK_LIMIT,
    /** Receipt structure or source ownership is inconsistent. */
    INVALID_TRACE,
}

/** Closed application coverage failures; these do not overwrite completed cryptographic results. */
public enum class XmlPayloadCoverageRejection {
    /** Required source path, QName or parent QName did not match. */
    LOCATION_MISMATCH,
    /** The required direct Reference does not supply the complete witness. */
    REFERENCE_WITNESS_MISSING,
    /** Some required content is omitted or its exclusion is forbidden. */
    CONTENT_NOT_INCLUDED,
    /** Required comments were not committed by the admitted reference/transform. */
    COMMENTS_NOT_COMMITTED,
    /** The required source namespace and actual output-context binding do not both match. */
    NAMESPACE_NOT_COMMITTED,
    /** Required canonical context could not be proved. */
    CONTEXT_NOT_PROVEN,
    /** Receipt capacity prevented a complete coverage decision. */
    RECEIPT_LIMIT,
}
