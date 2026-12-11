package kotlinxmlsigner

import java.util.Collections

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

/** Selection and graph policy used by the explicit Manifest verifier. */
public class XmlSignatureManifestOptions(
    /** The signature to verify in the owned source. */
    public val signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
    /** Exact caller-approved identifier declarations for the source. */
    public val idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    /** Independent depth and child-reference budgets. */
    public val limits: XmlSignatureManifestLimits = XmlSignatureManifestLimits(),
)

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

/** One attempted digest inside an authenticated Manifest. */
public class XmlSignatureManifestReferenceResult
internal constructor(
    path: List<Int>,
    /** Actual digest check outcome. */
    public val state: XmlSignatureCheckState,
    /** A typed processing failure when available. */
    public val failure: XmlSignatureFailure?,
) {
    /** The direct SignedInfo index followed by zero-based child-reference indices. */
    public val path: List<Int> = Collections.unmodifiableList(ArrayList(path))
}

/** A typed failure during declaration admission or child-reference preflight. */
public class XmlSignatureManifestIssue
internal constructor(
    path: List<Int>,
    /** The declaration admission reason when the graph policy prevents traversal. */
    public val rejection: XmlSignatureManifestRejection?,
    /** A typed processing failure when available. */
    public val failure: XmlSignatureFailure?,
) {
    /** The direct SignedInfo index followed by zero-based child-reference indices. */
    public val path: List<Int> = Collections.unmodifiableList(ArrayList(path))
}

/** Results of the explicit Manifest policy, distinct from direct signature integrity. */
public class XmlSignatureManifestVerification
internal constructor(
    /** VALID means all encountered Manifest references passed; the list can be empty. */
    public val state: XmlSignatureCheckState,
    references: List<XmlSignatureManifestReferenceResult>,
    /** The first declaration or preflight issue, if traversal stopped for that reason. */
    public val issue: XmlSignatureManifestIssue?,
) {
    /** Attempted child digests in depth-first encounter order. */
    public val references: List<XmlSignatureManifestReferenceResult> =
        Collections.unmodifiableList(ArrayList(references))
}
