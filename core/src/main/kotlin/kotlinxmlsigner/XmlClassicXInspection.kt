package kotlinxmlsigner

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.signature.SignatureCanonicalization

/** The implicit, same-parent timestamp input selected on a Classic X signature. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public enum class XmlClassicXTimestampKind {
    /** SigAndRefsTimeStamp covers SignatureValue and the preceding applicable properties. */
    SIGNATURE_AND_REFERENCES,
    /** RefsOnlyTimeStamp covers the preceding validation-reference properties. */
    REFERENCES_ONLY,
}

/**
 * One captured Classic X timestamp property on the same verified XML snapshot.
 *
 * Authenticated timestamp, signer trust, policy and chronology require separate evidence
 * assessment. The exact input preserves the covered elements in their XML order.
 */
@Suppress("LibraryEntitiesShouldNotBePublic")
public class XmlClassicXTimestampInput
internal constructor(
    /** The timestamp kind from the exact selected property. */
    public val kind: XmlClassicXTimestampKind,
    private val method: SignatureCanonicalization,
    private val canonicalInput: ByteArray,
    private val token: ByteArray,
) {
    /** Effective canonicalization URI applied to each contributing element. */
    public val canonicalizationAlgorithm: String
        get() = method.uri

    /** Effective exclusive namespace prefixes, or null for an inclusive algorithm. */
    public val inclusiveNamespacePrefixes: Set<String>?
        get() = method.inclusivePrefixes

    /** A detached copy of the exact octet stream for timestamp authentication. */
    public fun copyCanonicalInput(): ByteArray = canonicalInput.copyOf()

    /** A detached copy of the encapsulated candidate bytes for CMS assessment. */
    public fun copyTokenDer(): ByteArray = token.copyOf()
}

/** The independent result for the set of Classic X reference timestamps. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public sealed interface XmlClassicXReferenceTimestamps {
    /** A prerequisite prevented examination of the reference timestamps. */
    public data object NotExamined : XmlClassicXReferenceTimestamps

    /** The selected signature has no reference timestamp in the admitted unsigned container. */
    public data object Absent : XmlClassicXReferenceTimestamps

    /** All captured reference timestamps in XML order. */
    public class Captured internal constructor(inputs: List<XmlClassicXTimestampInput>) :
        XmlClassicXReferenceTimestamps {
        /** Ordered inputs. Each token must be authenticated independently. */
        public val inputs: List<XmlClassicXTimestampInput> = snapshotList(inputs)
    }

    /** Processing withheld the reference timestamp collection. */
    @Suppress("UseDataClass")
    public class NotCaptured
    internal constructor(
        /** Rejected, unsupported or processing-failure category. */
        public val disposition: XmlXadesTimestampDisposition,
        /** Diagnostic code from the capture checks. */
        public val reasonCode: String,
    ) : XmlClassicXReferenceTimestamps
}

/** Signed prerequisites and unsigned evidence inputs from the same selected signature. */
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlClassicXInspection
internal constructor(
    /** Integrity, certificate binding and coverage for the selected signed data object. */
    public val signedPrerequisites: XmlXadesSignedPrerequisites,
    /** Direct SignatureTimeStamp inputs and their separate disposition. */
    public val signatureTimestamps: XmlXadesTimestamps,
    /** Captured XML validation references and their separate disposition. */
    public val validationReferences: XmlClassicValidationReferenceObservation,
    /** Reference timestamp inputs and their separate disposition. */
    public val referenceTimestamps: XmlClassicXReferenceTimestamps,
)
