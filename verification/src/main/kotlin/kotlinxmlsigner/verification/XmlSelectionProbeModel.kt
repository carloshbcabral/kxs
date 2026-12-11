package kotlinxmlsigner.verification

/** Typed synthetic fixtures generated from the frozen private M59 matrix. */
internal data class XmlSelectionVector(
    val id: String,
    val label: String,
    val input: XmlSelectionInput,
    val expected: XmlSelectionExpected,
    val assertions: XmlSelectionAssertions = XmlSelectionAssertions(),
    val sourceJsonBase64: String,
)

internal data class XmlSelectionInput(
    val xml: String,
    val selection: XmlSelectionSpec,
    val canonicalization: XmlSelectionCanonicalization,
    val transform: XmlSelectionTransform? = null,
    val limits: XmlSelectionLimits = XmlSelectionLimits(),
    val referenceLimits: XmlSelectionReferenceLimits = XmlSelectionReferenceLimits(),
)

internal data class XmlSelectionSpec(
    val mode: String,
    val isPresent: Boolean = false,
    val value: String? = null,
    val isCommentsEligible: Boolean = true,
    val include: List<XmlSelectionAtom> = emptyList(),
    val exclude: List<XmlSelectionAtom> = emptyList(),
)

internal data class XmlSelectionAtom(
    val kind: String,
    val elementPath: List<Int>,
    val namespaceUri: String = "",
    val localName: String = "",
    val prefix: String = "",
    val normalizedChildIndex: Int = 0,
    val attributes: String? = null,
    val namespaces: String? = null,
)

internal data class XmlSelectionCanonicalization(
    val algorithm: String,
    val isIncludingComments: Boolean,
    val inclusiveNamespacePrefixes: List<String>,
)

internal data class XmlSelectionTransform(
    val algorithm: String,
    val transformElementPath: List<Int>? = null,
    val isDerivingNearestSignature: Boolean = false,
    val unresolvedTransformLocation: String? = null,
)

internal data class XmlSelectionLimits(val maxNodes: Int? = null, val maxOutputBytes: Int? = null)

internal data class XmlSelectionReferenceLimits(val maxIdClaims: Int? = null)

internal data class XmlSelectionExpected(
    val outcome: String,
    val utf8: String? = null,
    val hex: String? = null,
    val bytes: Int? = null,
    val sha256: String? = null,
    val reason: String? = null,
    val hasNoPartialOutput: Boolean = false,
    val hasSafeDiagnostics: Boolean = false,
    val hasCheckpointObservedAfterTraversalStarted: Boolean = false,
    val sameBytes: String? = null,
    val hasDifferentOwners: Boolean = false,
    val hasForeignKeysRejected: Boolean = false,
)

internal data class XmlSelectionAssertions(
    val identity: XmlSelectionIdentity = XmlSelectionIdentity(),
    val membership: XmlSelectionMembership = XmlSelectionMembership(),
    val coverageRequirement: XmlSelectionCoverageRequirement? = null,
    val expectedCoverage: XmlSelectionCoverageExpected? = null,
    val expectedLocation: XmlSelectionLocation? = null,
    val operation: XmlSelectionOperation = XmlSelectionOperation(),
)

internal data class XmlSelectionIdentity(
    val isDocumentDistinctFromRoot: Boolean = false,
    val distinctPairs: List<List<List<Int>>> = emptyList(),
    val textNodesAtRoot: Int? = null,
    val textValues: List<String> = emptyList(),
    val hasDistinctTextKeys: Boolean = false,
    val sourceIdStillResolves: XmlSelectionIdIdentity? = null,
    val hasNoSyntheticIdClaims: Boolean = false,
    val distinctNamespacePairs: List<XmlSelectionNamespaceIdentity> = emptyList(),
)

internal data class XmlSelectionIdIdentity(val value: String, val elementPath: List<Int>)

internal data class XmlSelectionNamespaceIdentity(
    val firstOwner: List<Int>,
    val secondOwner: List<Int>,
    val prefix: String,
    val sameUri: String,
)

internal data class XmlSelectionMembership(
    val retainedElementPaths: List<List<Int>> = emptyList(),
    val excludedElementPaths: List<List<Int>> = emptyList(),
)

internal data class XmlSelectionCoverageRequirement(
    val kind: String,
    val elementPath: List<Int>,
    val namespaceUri: String = "",
    val localName: String = "",
)

internal data class XmlSelectionCoverageExpected(
    val outcome: String,
    val isElementPresent: Boolean,
    val isAttributePresent: Boolean? = null,
)

internal data class XmlSelectionLocation(
    val expectedElementPath: List<Int>,
    val requiredParentPath: List<Int>,
)

internal data class XmlSelectionOperation(
    val kind: String? = null,
    val minimumCompletedVisits: Int = 0,
    val workerDispatcher: String? = null,
    val iterations: Int = 0,
    val mutation: String? = null,
    val isRequiringSnapshotStable: Boolean = false,
)

internal data class XmlSelectionProbeRow(
    val id: String,
    val status: String,
    val actualOutcome: String,
    val reason: String? = null,
    val observations: List<String> = emptyList(),
)
