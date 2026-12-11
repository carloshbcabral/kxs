package kotlinxmlsigner

import java.util.Collections
import kotlinxmlsigner.internal.detached.DetachedCheckedResource

/** Completed standalone XML and the exact raw bytes used again during final self-verification. */
public class XmlCreatedDetachedSignature
internal constructor(
    /** Complete serialized Signature XML; no payload bytes or private-key material are embedded. */
    public val xml: String,
    /** Immutable selected URI and signature method. */
    public val options: XmlDetachedSignatureOptions,
    /** Owned authenticated octets, independent of any later caller-array mutation. */
    public val payload: XmlProtectedOctets,
) : XmlSignatureCreation {
    init {
        require(options.referenceUri == payload.referenceUri) {
            "Detached creation options and protected octets must identify the same resource."
        }
    }
}

/** Detached integrity and independent exact-URI coverage; it does not supply XML element views. */
public class XmlDetachedSignatureChecked
internal constructor(
    /** Actual SignatureValue state, separate from reference and application coverage. */
    public val signature: XmlSignatureCheckState,
    /** Actual combined SignatureValue and Reference integrity state. */
    public val integrity: XmlSignatureCheckState,
    references: List<XmlSignatureReferenceResult>,
    /** Match requires the requested URI and completely valid integrity over the owned bytes. */
    public val coverage: XmlPayloadCoverageState,
    resource: DetachedCheckedResource,
    /** Trust, certificate, revocation, time and application profiles remain NOT_ASSESSED. */
    public val assessments: XmlSignatureAssessments,
) : XmlSignatureVerification {
    /** Owned unmodifiable Reference states; this profile admits exactly one. */
    public val references: List<XmlSignatureReferenceResult> =
        Collections.unmodifiableList(ArrayList(references))

    /** Admitted declared logical URI, without normalization or implicit base resolution. */
    public val referenceUri: String = resource.referenceUri
    /** Independently supplied exact application expectation. */
    public val requiredReferenceUri: String = resource.requiredReferenceUri
    /** Nonnull only after every integrity and coverage predicate passes. */
    public val payload: XmlProtectedOctets? = resource.payload

    init {
        require(payload == null || hasAdmissionStates()) {
            "Protected octets require valid integrity and matching exact resource coverage."
        }
    }

    private fun hasAdmissionStates(): Boolean =
        signature == XmlSignatureCheckState.VALID &&
            integrity == XmlSignatureCheckState.VALID &&
            coverage == XmlPayloadCoverageState.MATCH &&
            referenceUri == requiredReferenceUri &&
            references.size == 1 &&
            references.single().index == 0 &&
            references.single().state == XmlSignatureCheckState.VALID &&
            references.single().canonicalization == null &&
            references.single().failure == null &&
            payload?.referenceUri == referenceUri
}
