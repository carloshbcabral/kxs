package kotlinxmlsigner

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xades.DirectTimeInput
import kotlinxmlsigner.internal.xades.XadesProfileInspectionResult

/**
 * Findings from a single verified XML snapshot. Compare the signed conditions, required payload
 * coverage and direct timestamp separately. This operation issues no application content and makes
 * no decision about the XML signer's trust, certificate status, time or timestamped profile.
 */
public class XmlXadesTimestampInspection
internal constructor(
    checks: XadesVerificationChecks,
    inspection: XadesProfileInspectionResult,
    failure: XmlSignatureFailure?,
    timestamp: DirectTimeInput,
) {
    /**
     * Signed prerequisites for the selected base family, including independent coverage results.
     */
    public val signedPrerequisites: XmlXadesSignedPrerequisites =
        XmlXadesSignedPrerequisites(checks, inspection, failure)

    /** Direct SignatureTimeStamp observation from the same selected signature. */
    public val directTimestamp: XmlXadesDirectTimestamp = timestamp.observation()
}

/** Assessment of the supported signed conditions for the requested XAdES base family. */
public enum class XmlXadesSignedStatus {
    /** The signed conditions matched. Required payload coverage is reported separately. */
    MATCHED,
    /** A required signed condition failed. */
    REJECTED,
    /** A signed condition uses a form outside this operation's scope. */
    UNSUPPORTED,
    /** Verification did not reach a verdict on these signed conditions. */
    NOT_ASSESSED,
}

/**
 * Results about the selected XML signature, its signed properties and the requested data object.
 */
public class XmlXadesSignedPrerequisites
internal constructor(
    checks: XadesVerificationChecks,
    inspection: XadesProfileInspectionResult,
    /** Typed verification failure, when processing reported one. */
    public val failure: XmlSignatureFailure?,
) {
    /** The base family whose signed conditions were evaluated. */
    public val family: XmlXadesProfile = inspection.assessment.selected

    /**
     * Result for the signed prerequisites. Check [coverage] for the required application object.
     */
    public val status: XmlXadesSignedStatus =
        when (inspection.assessment.status) {
            XmlXadesProfileStatus.CONFORMS -> XmlXadesSignedStatus.MATCHED
            XmlXadesProfileStatus.REJECTED -> XmlXadesSignedStatus.REJECTED
            XmlXadesProfileStatus.UNSUPPORTED -> XmlXadesSignedStatus.UNSUPPORTED
            XmlXadesProfileStatus.NOT_ASSESSED -> XmlXadesSignedStatus.NOT_ASSESSED
        }

    /** Optional reason supplied by the signed-property checks. */
    public val reasonCode: String? = inspection.assessment.reasonCode

    /** Position of the authenticated reference to this signature's SignedProperties. */
    public val signedPropertiesReferenceIndex: Int? =
        inspection.assessment.signedPropertiesReferenceIndex

    /** Outcome of binding the supplied certificate to the XML signature and signed property. */
    public val certificateBinding: XmlXadesCertificateBinding = inspection.certificateBinding

    /** Authenticated SigningTime text, when present and assessed. It is a signer's claim. */
    public val claimedSigningTime: String? = inspection.claimedSigningTime

    /** Cryptographic SignatureValue check. */
    public val signature: XmlSignatureCheckState = checks.signature

    /** Combined signature and reference integrity check. */
    public val integrity: XmlSignatureCheckState = checks.integrity

    /** Immutable snapshot of the reference checks in SignedInfo order. */
    public val references: List<XmlSignatureReferenceResult> = snapshotList(checks.references)

    /** Coverage of the application-selected data object, independent of [status]. */
    public val coverage: XmlPayloadCoverage = checks.coverage

    /** Platform admission of the supplied XML signer certificate. */
    public val certificateAdmission: XmlXadesCertificateAdmission = checks.certificateAdmission
}
