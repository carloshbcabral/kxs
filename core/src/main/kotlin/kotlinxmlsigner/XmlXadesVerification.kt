package kotlinxmlsigner

import kotlinxmlsigner.internal.collections.snapshotList

/** Admission of the caller-supplied certificate input at the platform boundary. */
public enum class XmlXadesCertificateAdmission {
    /** Android JCA accepted one X.509 certificate and returned the same encoded bytes. */
    PLATFORM_ACCEPTED_EXACT_BYTES,
    /** The input exceeded the byte limit or failed the exact X.509 input boundary. */
    REJECTED,
}

/** Independent integrity, profile, trust and application-content observations. */
public class XmlXadesVerification
internal constructor(
    checks: XadesVerificationChecks,
    /** Assessment of the XAdES profile selected for this operation. */
    public val profile: XmlXadesProfileAssessment,
    /** Outcome of binding the supplied certificate to the checked signature. */
    public val certificateBinding: XmlXadesCertificateBinding,
    /** The claimed time from authenticated SigningTime, when it was present and assessed. */
    public val claimedSigningTime: String? = null,
    /** The owned canonical projection issued after integrity, profile and coverage match. */
    public val payload: XmlProtectedPayload? = null,
    /** The typed verification failure, when one was reported. */
    public val failure: XmlSignatureFailure? = null,
) {
    /** Outcome of the cryptographic signature-value check. */
    public val signature: XmlSignatureCheckState = checks.signature

    /** Combined signature-value and Reference integrity state. */
    public val integrity: XmlSignatureCheckState = checks.integrity

    /** Immutable snapshot of the Reference results in signature order. */
    public val references: List<XmlSignatureReferenceResult> = snapshotList(checks.references)

    /** Coverage of the caller-required payload by the authenticated data Reference. */
    public val coverage: XmlPayloadCoverage = checks.coverage

    /** Platform admission state of the caller-supplied certificate bytes. */
    public val certificateAdmission: XmlXadesCertificateAdmission = checks.certificateAdmission

    /** Signer trust state, always [XmlSignatureAssessmentState.NOT_ASSESSED] here. */
    public val signerTrust: XmlSignatureAssessmentState = XmlSignatureAssessmentState.NOT_ASSESSED

    /** Certificate path state, always [XmlSignatureAssessmentState.NOT_ASSESSED] here. */
    public val certificatePath: XmlSignatureAssessmentState =
        XmlSignatureAssessmentState.NOT_ASSESSED

    /** Certificate revocation state, always [XmlSignatureAssessmentState.NOT_ASSESSED] here. */
    public val revocation: XmlSignatureAssessmentState = XmlSignatureAssessmentState.NOT_ASSESSED

    /** Trusted-time state, always [XmlSignatureAssessmentState.NOT_ASSESSED] here. */
    public val trustedTime: XmlSignatureAssessmentState = XmlSignatureAssessmentState.NOT_ASSESSED
}

// Keep the internal constructor carrier's identity semantics and member surface.
@Suppress("UseDataClass")
internal class XadesVerificationChecks(
    val signature: XmlSignatureCheckState,
    val integrity: XmlSignatureCheckState,
    val references: List<XmlSignatureReferenceResult>,
    val coverage: XmlPayloadCoverage,
    val certificateAdmission: XmlXadesCertificateAdmission,
)
