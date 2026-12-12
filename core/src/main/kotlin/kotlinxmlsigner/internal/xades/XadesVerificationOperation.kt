package kotlinxmlsigner.internal.xades

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XadesVerificationChecks
import kotlinxmlsigner.XmlClassicArchiveTimestamps
import kotlinxmlsigner.XmlClassicValidationReferenceObservation
import kotlinxmlsigner.XmlClassicXReferenceTimestamps
import kotlinxmlsigner.XmlClassicXlValues
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlXadesCertificateAdmission
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.captureClassicValidationRefs
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SigningCertificateIdentity
import kotlinxmlsigner.internal.signatureapi.SignaturePayloadAdmissionResult
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOperation
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.signatureapi.VerifiedSignatureSnapshot
import kotlinxmlsigner.internal.signatureapi.mismatchingPayload
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Applies the requested XAdES profile to the same checked signature and payload witness. */
internal class XadesVerificationOperation(
    private val options: SignatureVerificationOptions,
    workerDispatcher: CoroutineDispatcher,
    private val checkpoint: () -> Unit,
) {
    private val signature = SignatureVerificationOperation(options, workerDispatcher, checkpoint)

    suspend fun verify(
        request: XadesVerificationRequest,
        certificate: SigningCertificateIdentity,
    ): XadesWorkerResult {
        val checked =
            signature.verifySnapshot(
                xml = request.xml,
                key = certificate.publicKey,
                requirement = request.requirement,
                selection = request.selection,
            )
        val semanticTree = ProfileSemanticTree(checked.tree)
        val digestMatcher = JcaSignatureCrypto(options.rsa, checkpoint)
        val identity =
            JcaProfileCertificate(
                der = request.certificateDer,
                certificate = certificate,
                digestMatcher = digestMatcher,
                checkpoint = checked.tree.work.checkpoint,
            )
        val inspection =
            request.signedProfile.inspect(
                inspector = XadesProfileInspection(semanticTree, request.unsignedScope),
                verified = checked.result,
                certificate = identity,
                matcher = digestMatcher,
            )
        val admission = xadesAdmission(checked, request.requirement, inspection.dataReference)
        val protectedPayload =
            admission.payload?.takeIf {
                inspection.assessment.status == XmlXadesProfileStatus.CONFORMS
            }
        val isTimestampScope = request.unsignedScope != XadesUnsignedScope.BASE_ONLY
        val issuesSignedPayload =
            request.unsignedScope == XadesUnsignedScope.CLASSIC_VALIDATION_REFERENCES ||
                request.unsignedScope == XadesUnsignedScope.BASELINE_EVIDENCE_VALUES
        val unsigned =
            if (isTimestampScope && protectedPayload != null) {
                captureUnsigned(
                    snapshot = checked,
                    tree = semanticTree,
                    request = request,
                    properties = inspection.unsignedProperties,
                )
            } else {
                XadesUnsignedCapture.Empty
            }
        return XadesWorkerResult(
            scope = request.unsignedScope,
            checks =
                XadesVerificationChecks(
                    signature = SignaturePublicMapping.state(checked.result.signatureState),
                    integrity = SignaturePublicMapping.state(checked.result.integrityState),
                    references = checked.publicReferences(),
                    coverage = admission.coverage,
                    certificateAdmission =
                        XmlXadesCertificateAdmission.PLATFORM_ACCEPTED_EXACT_BYTES,
                ),
            inspection = inspection.copy(dataReference = null, unsignedProperties = null),
            payload = if (!isTimestampScope || issuesSignedPayload) protectedPayload else null,
            unsigned = unsigned,
        )
    }

    private fun captureUnsigned(
        snapshot: VerifiedSignatureSnapshot,
        tree: ProfileSemanticTree,
        request: XadesVerificationRequest,
        properties: XmlNodeKey?,
    ): XadesUnsignedCapture {
        if (request.unsignedScope == XadesUnsignedScope.BASELINE_ARCHIVE) {
            val archives =
                BaselineArchiveCapture(tree, snapshot.canonicalWork)
                    .inspect(verified = snapshot.result, unsigned = properties)
            return XadesUnsignedCapture.Empty.copy(baselineArchives = archives)
        }
        val timestamp =
            captureDirectTimestamp(
                snapshot = snapshot,
                tree = tree,
                request = request,
                properties = properties,
            )
        val references =
            if (request.unsignedScope.isClassicEvidence()) {
                captureClassicValidationRefs(tree, properties)
            } else {
                XmlClassicValidationReferenceObservation.NotExamined
            }
        val isArchiveScope = request.unsignedScope == XadesUnsignedScope.CLASSIC_ARCHIVE
        val isLongTermScope =
            isArchiveScope || request.unsignedScope == XadesUnsignedScope.CLASSIC_LONG_TERM_VALUES
        val classicX =
            if (
                isLongTermScope ||
                    request.unsignedScope == XadesUnsignedScope.CLASSIC_REFERENCE_TIMESTAMPS
            ) {
                ClassicXCapture(
                        tree,
                        snapshot.canonicalWork,
                        scope = request.unsignedScope,
                    )
                    .inspect(signature = snapshot.result.shape.signature, unsigned = properties)
            } else {
                XmlClassicXReferenceTimestamps.NotExamined
            }
        val values =
            if (isLongTermScope) {
                captureClassicXlValues(tree, properties)
            } else {
                XmlClassicXlValues.NotExamined
            }
        val archives =
            if (isArchiveScope) {
                ClassicArchiveCapture(tree, snapshot.canonicalWork)
                    .inspect(verified = snapshot.result, unsigned = properties)
            } else {
                XmlClassicArchiveTimestamps.NotExamined
            }
        return XadesUnsignedCapture(
            timestamp = timestamp,
            references = references,
            classicX = classicX,
            classicXlValues = values,
            archives = archives,
        )
    }

    private fun xadesAdmission(
        checked: VerifiedSignatureSnapshot,
        requirement: XmlPayloadRequirement,
        reference: XadesDataReference?,
    ): SignaturePayloadAdmissionResult =
        if (
            reference != null &&
                (reference.index != requirement.referenceIndex ||
                    reference.target != checked.payloadKey)
        ) {
            mismatchingPayload(
                XmlSignatureFailure.Coverage(XmlPayloadCoverageRejection.REFERENCE_WITNESS_MISSING),
            )
        } else {
            checked.admission
        }
}

private fun captureDirectTimestamp(
    snapshot: VerifiedSignatureSnapshot,
    tree: ProfileSemanticTree,
    request: XadesVerificationRequest,
    properties: XmlNodeKey?,
): DirectTimeInput {
    val isBaselineEvidenceScope =
        request.unsignedScope == XadesUnsignedScope.BASELINE_EVIDENCE_VALUES
    return DirectTimeCapture(tree, request).inspect(properties) {
        snapshot.xadesProperties(
            capturesValidationData = isBaselineEvidenceScope,
            capturesSignatureData = false,
            capturesDirectValues = isBaselineEvidenceScope,
        )
    }
}
