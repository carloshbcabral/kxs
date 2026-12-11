package kotlinxmlsigner

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationSelection
import kotlinxmlsigner.internal.xades.XadesSignedProfile
import kotlinxmlsigner.internal.xades.XadesUnsignedScope
import kotlinxmlsigner.internal.xades.XadesVerificationRequest
import kotlinxmlsigner.internal.xades.XadesWorkerResult

/**
 * Offline XAdES verification for Classic BES, explicit EPES and Baseline B-B on Android.
 *
 * The selected signature must directly incorporate its properties in one Object and authenticate
 * one ordinary same-document data reference. Archive inspection also admits other direct objects as
 * archive contributions. Plain canonicalization and the enveloped-signature transform with optional
 * final canonicalization are supported for data. Both profiles admit RSA-SHA256 and ECDSA-SHA256
 * with SHA-256 reference digests. The caller supplies the signing certificate and exact required
 * payload. Choose an [XmlSignatureIdPolicy] that registers the application's ID spelling and the
 * unqualified Id used for the selected XAdES structures.
 *
 * Parsing, cryptography, profile verification and public result construction run on the borrowed
 * worker dispatcher. Certificate DER is copied before dispatch and limited to 16 KiB. Cancellation
 * propagates. Only the result's owned protected payload is application content. Signer trust, path
 * validity, revocation and trusted time require the separate applicable assessments.
 */
// Thirteen explicit operations share one selected verification worker. Moving this operation to a
// different facade would change the caller's API; review the exception if the operation set
// changes.
@Suppress("TooManyFunctions")
public class XmlXadesVerifier(
    xmlLimits: XmlLimits = XmlLimits(),
    referenceLimits: XmlSignatureReferenceLimits = XmlSignatureReferenceLimits(),
    signatureLimits: XmlSignatureLimits = XmlSignatureLimits(),
    receiptLimits: XmlSignatureReceiptLimits = XmlSignatureReceiptLimits(),
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val verify =
        XadesVerificationDispatch(
            options =
                SignatureVerificationOptions(
                    xml = xmlLimits,
                    reference = referenceLimits,
                    signature = signatureLimits,
                    receipt = receiptLimits,
                    rsa = rsaPolicy,
                ),
            workerDispatcher = workerDispatcher,
        )

    /** Assesses the Classic BES signing-certificate-property route in TS 101 903 V1.4.2. */
    public suspend fun verifyClassicBes(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlXadesVerification =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Classic,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            ),
            issue = XadesWorkerResult::baseVerification,
        )

    /**
     * Verifies the Classic signed prerequisites and an explicit, caller-authorized signature
     * policy.
     *
     * [expectedPolicy] supplies a local document, an exact identifier and a literal HTTPS
     * qualifier. The supported form uses SHA-256 and exactly one SPURI. The policy is evaluated on
     * the selected signature's authenticated SignedProperties. The protected payload is issued only
     * when the required data reference and the supplied policy both match.
     */
    // Keep the same signature selector and ID policy as Classic BES.
    @Suppress("LongParameterList")
    public suspend fun verifyClassicEpes(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        expectedPolicy: XmlClassicEpesPolicy,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlClassicEpesVerification =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile(XmlXadesProfile.CLASSIC_BES, expectedPolicy),
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            ),
            issue = XadesWorkerResult::classicEpesVerification,
        )

    /** Assesses the Baseline B-B profile in EN 319 132-1 V1.3.1. */
    public suspend fun verifyBaselineBb(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlXadesVerification =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Baseline,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            ),
            issue = XadesWorkerResult::baseVerification,
        )

    /**
     * Inspects the selected signature using the supported Classic BES signed prerequisites. A
     * captured direct SignatureTimeStamp supplies input for separate evidence validation.
     */
    public suspend fun inspectClassicTimestamp(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlXadesTimestampInspection =
        verify(
            directTimestampRequest(
                signedProfile = XadesSignedProfile.Classic,
                xml = xml,
                signingCertificateDer = signingCertificateDer,
                requiredPayload = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            ),
            issue = XadesWorkerResult::directAssessment,
        )

    /**
     * Inspects the selected signature using the supported Baseline B-B signed prerequisites. A
     * captured direct SignatureTimeStamp supplies input for separate evidence validation.
     */
    public suspend fun inspectBaselineTimestamp(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlXadesTimestampInspection =
        verify(
            directTimestampRequest(
                signedProfile = XadesSignedProfile.Baseline,
                xml = xml,
                signingCertificateDer = signingCertificateDer,
                requiredPayload = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            ),
            issue = XadesWorkerResult::directAssessment,
        )

    /**
     * Inspects one Baseline timestamp, its adjacent validation data and direct signature values.
     * All observations and the signed payload belong to the same selected operation. The caller
     * assesses candidate identity, path, status, policy and time before relying on them.
     */
    public suspend fun inspectBaselineEvidenceValues(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlBaselineEvidenceInspection =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Baseline,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                unsignedScope = XadesUnsignedScope.BASELINE_EVIDENCE_VALUES,
            ),
            issue = XadesWorkerResult::baselineEvidenceInspection,
        )

    /**
     * Captures direct, same-parent Baseline archive timestamp inputs and their adjacent evidence.
     *
     * The signed prerequisites and exact required payload must match this selected snapshot.
     * Earlier unsigned data is included only in the inputs whose archive cutoff covers it.
     * Canonical archive octets include transformed signed data and enclosing evidence. Treat them
     * as sensitive evidence inputs. Application admission, authentication, status and time have
     * separate result contracts.
     */
    // Keep the profile-specific name used by callers of archive timestamp inspection.
    @Suppress("FunctionNameMaxLength")
    public suspend fun inspectBaselineArchiveTimestamps(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlBaselineArchiveInspection =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Baseline,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                unsignedScope = XadesUnsignedScope.BASELINE_ARCHIVE,
            ),
            issue = XadesWorkerResult::baselineArchiveInspection,
        )

    /** Inspects one to eight ordered direct timestamps with the Classic signed prerequisites. */
    public suspend fun inspectClassicTimestamps(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlXadesTimestamps =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Classic,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                unsignedScope = XadesUnsignedScope.ORDERED_TIMESTAMPS,
            ),
            issue = XadesWorkerResult::orderedAssessment,
        )

    /** Inspects one to eight ordered direct timestamps with the Baseline signed prerequisites. */
    public suspend fun inspectBaselineTimestamps(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlXadesTimestamps =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Baseline,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                unsignedScope = XadesUnsignedScope.ORDERED_TIMESTAMPS,
            ),
            issue = XadesWorkerResult::orderedAssessment,
        )

    /**
     * Reads the direct Classic timestamp and validation references on one verified snapshot.
     *
     * The Classic signed prerequisites and [requiredPayload] must match before unsigned capture.
     * Each observation supplies evidence input for separate CMS, path, revocation and time checks.
     */
    public suspend fun inspectClassicValidationRefs(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlClassicValidationReferencesInspection =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Classic,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                unsignedScope = XadesUnsignedScope.CLASSIC_VALIDATION_REFERENCES,
            ),
            issue = XadesWorkerResult::classicValidationReferences,
        )

    /**
     * Captures Classic X Type 1 and Type 2 inputs from one verified signature snapshot.
     *
     * Each supported same-parent property supplies one encapsulated candidate and its exact ordered
     * input. Signed prerequisites, direct timestamps and validation references are reported
     * separately. Token authentication, trust, revocation and chronology require evidence
     * assessment.
     */
    public suspend fun inspectClassicX(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlClassicXInspection =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Classic,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                unsignedScope = XadesUnsignedScope.CLASSIC_REFERENCE_TIMESTAMPS,
            ),
            issue = XadesWorkerResult::classicXInspection,
        )

    /**
     * Captures Classic X and the embedded certificate and revocation candidates from one snapshot.
     *
     * Capture requires the signed Classic prerequisites and [requiredPayload] to match. The
     * unsigned candidate values require separate binding to the captured references and assessment
     * of timestamp authentication, certificate paths, chronology and status.
     */
    public suspend fun inspectClassicXl(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlClassicXlInspection =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Classic,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                unsignedScope = XadesUnsignedScope.CLASSIC_LONG_TERM_VALUES,
            ),
            issue = XadesWorkerResult::classicXlInspection,
        )

    /**
     * Captures the ordered implicit Classic archive timestamps and prior X-L observations.
     *
     * Each archive contribution comes from the same admitted signature snapshot and exact required
     * payload. Prior unsigned observations are independent. Capture supplies archive octets and
     * candidate tokens for separate authentication and chronological assessment.
     */
    public suspend fun inspectClassicArchive(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlClassicArchiveInspection =
        verify(
            XadesVerificationRequest(
                signedProfile = XadesSignedProfile.Classic,
                xml = xml,
                certificateDer = signingCertificateDer,
                requirement = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                unsignedScope = XadesUnsignedScope.CLASSIC_ARCHIVE,
            ),
            issue = XadesWorkerResult::classicArchiveInspection,
        )
}

private fun directTimestampRequest(
    signedProfile: XadesSignedProfile,
    xml: String,
    signingCertificateDer: ByteArray,
    requiredPayload: XmlPayloadRequirement,
    selection: SignatureVerificationSelection,
): XadesVerificationRequest =
    XadesVerificationRequest(
        signedProfile = signedProfile,
        xml = xml,
        certificateDer = signingCertificateDer,
        requirement = requiredPayload,
        selection = selection,
        unsignedScope = XadesUnsignedScope.DIRECT_TIMESTAMP,
    )
