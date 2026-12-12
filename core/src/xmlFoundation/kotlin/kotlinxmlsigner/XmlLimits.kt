package kotlinxmlsigner

/**
 * Resource budgets for one XML document operation. Every value must be non-negative. Limits reject
 * an operation; they never truncate its input or output.
 */
public class XmlLimits(
    /**
     * Maximum bytes in the strict UTF-8 representation of the supplied decoded string. Wire-input
     * canonicalization additionally bounds the complete copied wire length by this same value. The
     * existing decoded check includes a leading signature scalar before line/BOM normalization.
     * Both independent checks apply; neither weakens the other.
     */
    public val maxInputBytes: Int = 1_048_576,
    /** Maximum bytes in the complete canonical UTF-8 result. */
    public val maxOutputBytes: Int = 4_194_304,
    /** Maximum simultaneously open elements; the document element has depth one. */
    public val maxDepth: Int = 64,
    /** Maximum retained element, text-segment, comment and processing-instruction nodes. */
    public val maxNodes: Int = 100_000,
    /** Maximum ordinary attributes on one element, excluding namespace declarations. */
    public val maxAttributesPerElement: Int = 128,
    /** Maximum namespace declarations on one element, including redundant declarations. */
    public val maxNamespacesPerElement: Int = 64,
    /**
     * Maximum accumulated UTF-16 units in parsed text, attribute values, namespace URIs, comments,
     * and processing-instruction targets/data. Includes discarded document whitespace and comments;
     * excludes element names, attribute names and prefixes.
     */
    public val maxTextCharacters: Int = 1_048_576,
) {
    init {
        require(maxInputBytes >= 0) { "maxInputBytes must be non-negative." }
        require(maxOutputBytes >= 0) { "maxOutputBytes must be non-negative." }
        require(maxDepth >= 0) { "maxDepth must be non-negative." }
        require(maxNodes >= 0) { "maxNodes must be non-negative." }
        require(maxAttributesPerElement >= 0) { "maxAttributesPerElement must be non-negative." }
        require(maxNamespacesPerElement >= 0) { "maxNamespacesPerElement must be non-negative." }
        require(maxTextCharacters >= 0) { "maxTextCharacters must be non-negative." }
    }
}
