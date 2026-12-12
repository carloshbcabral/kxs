package kotlinxmlsigner

import kotlinxmlsigner.internal.collections.snapshotList

/** Selection and graph policy used by the explicit Manifest verifier. */
public class XmlSignatureManifestOptions(
    /** The signature to verify in the owned source. */
    public val signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
    /** Exact caller-approved identifier declarations for the source. */
    public val idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    /** Independent depth and child-reference budgets. */
    public val limits: XmlSignatureManifestLimits = XmlSignatureManifestLimits(),
)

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
    public val path: List<Int> = snapshotList(path)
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
    public val path: List<Int> = snapshotList(path)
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
    public val references: List<XmlSignatureManifestReferenceResult> = snapshotList(references)
}
