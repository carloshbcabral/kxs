package kotlinxmlsigner

/** Graph budgets in addition to the verifier's existing shared selection and byte budgets. */
public class XmlSignatureManifestLimits(
    /** Maximum number of Manifest declarations on one path, including the first. */
    public val maxDepth: Int = 8,
    /** Maximum child references processed across all paths, including repeated edges. */
    public val maxReferences: Int = 128,
) {
    init {
        require(maxDepth in 1..MAX_DEPTH) { "Manifest depth must be between 1 and 32." }
        require(maxReferences in 1..MAX_REFERENCES) {
            "Manifest reference count must be between 1 and 4096."
        }
    }

    private companion object {
        const val MAX_DEPTH = 32
        const val MAX_REFERENCES = 4_096
    }
}

/** A reason an authenticated declaration could not be traversed. */
public enum class XmlSignatureManifestRejection {
    /** The reference did not identify an admitted Manifest owned by this Signature. */
    TARGET,
    /**
     * The reference did not authenticate the complete declaration under the admitted transforms.
     */
    TRANSFORM,
    /** The authenticated Manifest contained no Reference. */
    EMPTY,
    /** The operation reached its configured Manifest depth limit. */
    DEPTH_LIMIT,
    /** The operation reached its configured total child-reference limit. */
    REFERENCE_COUNT_LIMIT,
    /** The target appeared earlier on the same traversal path. */
    CYCLE,
}
