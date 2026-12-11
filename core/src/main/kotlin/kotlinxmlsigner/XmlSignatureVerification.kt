package kotlinxmlsigner

import java.util.Collections
import kotlinxmlsigner.internal.signature.SignatureTimestampMaterial
import kotlinxmlsigner.internal.signature.TimestampValidationDataMaterial

/** Closed result of one verification operation; public callers cannot issue these results. */
public sealed interface XmlSignatureVerification

/** Rejected operation; no partial payload or native provider/parser diagnostic is exposed. */
public class XmlSignatureRejected
internal constructor(
    /** The exact closed domain/reason that prevented the operation. */
    public val failure: XmlSignatureFailure,
) : XmlSignatureVerification

/**
 * Completed check states; application admission additionally requires a nonnull protected payload.
 */
public class XmlSignatureChecked
internal constructor(
    /**
     * Actual SignatureValue verification result, independently of Reference or coverage results.
     */
    public val signature: XmlSignatureCheckState,
    /** Aggregated SignatureValue and all direct Reference states. */
    public val integrity: XmlSignatureCheckState,
    references: List<XmlSignatureReferenceResult>,
    /** Required application coverage, which does not rewrite signature/integrity states. */
    public val coverage: XmlPayloadCoverage,
    /** Present only after every integrity and coverage gate passes for the owned snapshot. */
    public val payload: XmlProtectedPayload?,
    details: SignatureCheckedDetails,
) : XmlSignatureVerification {
    /** Explicit unassessed trust, certificate, revocation, time and profile domains. */
    public val assessments: XmlSignatureAssessments = details.assessments

    /** Child verification from the explicit Manifest policy, when requested. */
    public val manifest: XmlSignatureManifestVerification? = details.manifest

    /** Owned unmodifiable direct-Reference results, in their original SignedInfo order. */
    public val references: List<XmlSignatureReferenceResult> =
        Collections.unmodifiableList(ArrayList(references))

    init {
        require(payload == null || hasAdmissionStates()) {
            "A protected payload requires complete valid integrity and matching coverage."
        }
    }

    internal constructor(
        signature: XmlSignatureCheckState,
        integrity: XmlSignatureCheckState,
        references: List<XmlSignatureReferenceResult>,
        coverage: XmlPayloadCoverage,
        payload: XmlProtectedPayload?,
        assessments: XmlSignatureAssessments,
    ) : this(
        signature = signature,
        integrity = integrity,
        references = references,
        coverage = coverage,
        payload = payload,
        details = SignatureCheckedDetails(assessments, manifest = null),
    )

    private fun hasAdmissionStates(): Boolean =
        signature == XmlSignatureCheckState.VALID &&
            integrity == XmlSignatureCheckState.VALID &&
            references.isNotEmpty() &&
            references.all { it.state == XmlSignatureCheckState.VALID } &&
            coverage.state == XmlPayloadCoverageState.MATCH &&
            (manifest == null || manifest.state == XmlSignatureCheckState.VALID)
}

internal data class SignatureCheckedDetails(
    val assessments: XmlSignatureAssessments,
    val manifest: XmlSignatureManifestVerification?,
)

/**
 * One direct XAdES timestamp property bound to the verified signature snapshot.
 *
 * The canonical input and CMS bytes are owned by this result. The CMS tokens still require
 * authentication, policy, path, and time assessment by an evidence verifier.
 */
public class XmlSignatureTimestampInput
internal constructor(private val material: SignatureTimestampMaterial) {
    /** URI of the effective canonicalization algorithm applied to this SignatureValue. */
    public val canonicalizationAlgorithm: String
        get() = material.method.uri

    /** Effective prefix list for exclusive canonicalization, or null for inclusive algorithms. */
    public val inclusiveNamespacePrefixes: Set<String>?
        get() = material.method.inclusivePrefixes

    /** Adjacent unsigned candidates captured by [XmlSignatureVerifier.verifyWithTimestampData]. */
    public val validationData: XmlTimestampValidationData? =
        material.validationData?.let(::XmlTimestampValidationData)

    /** Returns a detached copy of the exact canonical SignatureValue input. */
    public fun copyCanonicalInput(): ByteArray = material.copyCanonicalInput()

    /** Returns each detached CMS token in source order. */
    public fun copyTokens(): List<ByteArray> = material.copyTokens()
}

/**
 * Untrusted validation candidates from the direct property following one XAdES timestamp.
 *
 * The byte arrays are detached copies in source order within each category. The result identifies
 * the containing timestamp property. Suitability for a particular CMS signer, path or date requires
 * separate validation. Embedded certificates confer no trust.
 */
public class XmlTimestampValidationData
internal constructor(private val material: TimestampValidationDataMaterial) {
    /** Returns copies of encapsulated certificate candidates. */
    public fun copyCertificates(): List<ByteArray> = material.copyCertificates()

    /** Returns copies of encapsulated CRL candidates. */
    public fun copyCrls(): List<ByteArray> = material.copyCrls()

    /** Returns copies of encapsulated OCSP response candidates. */
    public fun copyOcspResponses(): List<ByteArray> = material.copyOcspResponses()
}

/** Untrusted certificate and revocation candidates from an XAdES evidence source. */
public class XmlSignatureValidationData
internal constructor(private val material: TimestampValidationDataMaterial) {
    /** Returns copies of encapsulated certificate candidates. */
    public fun copyCertificates(): List<ByteArray> = material.copyCertificates()

    /** Returns copies of encapsulated CRL candidates. */
    public fun copyCrls(): List<ByteArray> = material.copyCrls()

    /** Returns copies of encapsulated OCSP response candidates. */
    public fun copyOcspResponses(): List<ByteArray> = material.copyOcspResponses()
}

/** XML signature verification and its admitted, ordered XAdES evidence inputs. */
public class XmlSignatureTimestampVerification
internal constructor(
    /** The XML integrity and payload coverage result for the same owned snapshot. */
    public val verification: XmlSignatureVerification,
    timestampInputs: List<XmlSignatureTimestampInput>,
    signatureValidationData: List<XmlSignatureValidationData> = emptyList(),
    /** Direct CertificateValues and RevocationValues from the explicit values operation. */
    public val directValidationData: XmlSignatureValidationData? = null,
) {
    /**
     * A read-only list in document order. Empty results include documents without timestamps and
     * results where payload admission failed. Check [verification] for the operation outcome.
     */
    public val timestampInputs: List<XmlSignatureTimestampInput> =
        Collections.unmodifiableList(ArrayList(timestampInputs))

    /** Direct AnyValidationData containers in document order from the opt-in evidence operation. */
    public val signatureValidationData: List<XmlSignatureValidationData> =
        Collections.unmodifiableList(ArrayList(signatureValidationData))
}
