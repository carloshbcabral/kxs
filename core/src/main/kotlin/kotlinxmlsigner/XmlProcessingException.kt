package kotlinxmlsigner

/** Rejection categories for the currently implemented XML document operation. */
public enum class XmlRejection {
    /** The input does not satisfy the supported XML document grammar. */
    MALFORMED_XML,
    /** An XML declaration requests a version other than XML 1.0. */
    UNSUPPORTED_XML_VERSION,
    /** A valid XML name cannot be represented by the selected parser implementation. */
    UNSUPPORTED_XML_NAME,
    /** A document type declaration was encountered; DTD processing is forbidden. */
    DTD_FORBIDDEN,
    /** An entity reference cannot be resolved from XML's predefined entities. */
    UNRESOLVED_ENTITY,
    /** A namespace declaration or name violates the supported namespace rules. */
    INVALID_NAMESPACE,
    /** An element repeats an attribute's expanded namespace URI and local name. */
    DUPLICATE_ATTRIBUTE,
    /** The wire input or decoded input's strict UTF-8 representation exceeds its byte budget. */
    INPUT_LIMIT,
    /** The number of simultaneously open elements exceeds its budget. */
    DEPTH_LIMIT,
    /** The retained document node count exceeds its budget. */
    NODE_LIMIT,
    /** One element exceeds its ordinary attribute count budget. */
    ATTRIBUTE_LIMIT,
    /** One element exceeds its namespace declaration count budget. */
    NAMESPACE_LIMIT,
    /** Accumulated parsed text exceeds its UTF-16 unit budget. */
    TEXT_LIMIT,
    /** The canonical UTF-8 result would exceed its byte budget. */
    OUTPUT_LIMIT,
    /** A character or UTF-16 sequence is not valid in XML 1.0. */
    INVALID_CHARACTER,
    /** An element path contains a negative ordinal. */
    INVALID_ELEMENT_PATH,
    /** The supplied element path does not identify an element in this document. */
    ELEMENT_NOT_FOUND,
}

/**
 * A document was rejected without returning partial output. Diagnostics contain no supplied XML,
 * key material, or parser exception message. Coroutine cancellation is propagated separately and is
 * never wrapped here.
 */
public class XmlProcessingException(
    /** Safe machine-readable rejection category, without supplied document content. */
    public val reason: XmlRejection,
) : IllegalArgumentException("XML document rejected: ${reason.name}.")
