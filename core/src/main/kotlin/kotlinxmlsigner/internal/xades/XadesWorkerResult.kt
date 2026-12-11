package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XadesVerificationChecks
import kotlinxmlsigner.XmlBaselineArchiveInspection
import kotlinxmlsigner.XmlBaselineArchiveTimestamps
import kotlinxmlsigner.XmlBaselineEvidenceInspection
import kotlinxmlsigner.XmlClassicArchiveInspection
import kotlinxmlsigner.XmlClassicArchiveTimestamps
import kotlinxmlsigner.XmlClassicEpesPolicyStatus
import kotlinxmlsigner.XmlClassicEpesVerification
import kotlinxmlsigner.XmlClassicValidationReferenceObservation
import kotlinxmlsigner.XmlClassicValidationReferencesInspection
import kotlinxmlsigner.XmlClassicXInspection
import kotlinxmlsigner.XmlClassicXReferenceTimestamps
import kotlinxmlsigner.XmlClassicXlInspection
import kotlinxmlsigner.XmlClassicXlValues
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlXadesSignedPrerequisites
import kotlinxmlsigner.XmlXadesTimestampInspection
import kotlinxmlsigner.XmlXadesTimestamps
import kotlinxmlsigner.XmlXadesVerification
import kotlinxmlsigner.observation
import kotlinxmlsigner.unavailable

internal data class XadesUnsignedCapture(
    val timestamp: DirectTimeInput,
    val references: XmlClassicValidationReferenceObservation,
    val classicX: XmlClassicXReferenceTimestamps = XmlClassicXReferenceTimestamps.NotExamined,
    val classicXlValues: XmlClassicXlValues = XmlClassicXlValues.NotExamined,
    val archives: XmlClassicArchiveTimestamps = XmlClassicArchiveTimestamps.NotExamined,
    val baselineArchives: XmlBaselineArchiveTimestamps = XmlBaselineArchiveTimestamps.NotExamined,
) {
    companion object {
        val Empty =
            XadesUnsignedCapture(
                DirectTimeInput.NotAssessed,
                XmlClassicValidationReferenceObservation.NotExamined,
            )
    }
}

/** Worker-only mappings with operation-specific issuance conditions. */
internal class XadesWorkerResult(
    private val scope: XadesUnsignedScope,
    private val checks: XadesVerificationChecks,
    private val inspection: XadesProfileInspectionResult,
    private val payload: XmlProtectedPayload? = null,
    private val failure: XmlSignatureFailure? = null,
    private val unsigned: XadesUnsignedCapture = XadesUnsignedCapture.Empty,
) {
    fun baselineEvidenceInspection(): XmlBaselineEvidenceInspection {
        check(scope == XadesUnsignedScope.BASELINE_EVIDENCE_VALUES)
        val captured = unsigned.timestamp as? DirectTimeInput.Captured
        return XmlBaselineEvidenceInspection(
            signedPrerequisites = XmlXadesSignedPrerequisites(checks, inspection, failure),
            directTimestamp = unsigned.timestamp.observation(),
            directValidationData = captured?.directValidationData,
            signedPayload = payload.takeIf { captured != null },
        )
    }

    fun baselineArchiveInspection(): XmlBaselineArchiveInspection {
        check(scope == XadesUnsignedScope.BASELINE_ARCHIVE && payload == null)
        return XmlBaselineArchiveInspection(
            signedPrerequisites = XmlXadesSignedPrerequisites(checks, inspection, failure),
            archiveTimestamps = unsigned.baselineArchives,
        )
    }

    fun classicValidationReferences(): XmlClassicValidationReferencesInspection {
        check(scope == XadesUnsignedScope.CLASSIC_VALIDATION_REFERENCES)
        return XmlClassicValidationReferencesInspection(
            signedPrerequisites = XmlXadesSignedPrerequisites(checks, inspection, failure),
            payload = payload,
            observation = unsigned.references,
            directTimestamp = unsigned.timestamp.observation(),
        )
    }

    fun classicXInspection(): XmlClassicXInspection {
        check(scope == XadesUnsignedScope.CLASSIC_REFERENCE_TIMESTAMPS && payload == null)
        return unsigned.issueClassicX(XmlXadesSignedPrerequisites(checks, inspection, failure))
    }

    fun classicXlInspection(): XmlClassicXlInspection {
        check(scope == XadesUnsignedScope.CLASSIC_LONG_TERM_VALUES && payload == null)
        return classicXl()
    }

    fun classicArchiveInspection(): XmlClassicArchiveInspection {
        check(scope == XadesUnsignedScope.CLASSIC_ARCHIVE && payload == null)
        return XmlClassicArchiveInspection(
            classicXl = classicXl(),
            archiveTimestamps = unsigned.archives,
        )
    }

    private fun classicXl(): XmlClassicXlInspection =
        XmlClassicXlInspection(
            classicX =
                unsigned.issueClassicX(XmlXadesSignedPrerequisites(checks, inspection, failure)),
            validationValues = unsigned.classicXlValues,
        )

    fun classicEpesVerification(): XmlClassicEpesVerification {
        check(scope == XadesUnsignedScope.BASE_ONLY)
        val policy = inspection.policy
        return XmlClassicEpesVerification(
            signedPrerequisites = XmlXadesSignedPrerequisites(checks, inspection, failure),
            policyStatus = policy.status,
            policyReasonCode = policy.reason,
            payload = payload.takeIf { policy.status == XmlClassicEpesPolicyStatus.MATCH },
        )
    }

    fun baseVerification(): XmlXadesVerification {
        check(scope == XadesUnsignedScope.BASE_ONLY)
        return XmlXadesVerification(
            checks = checks,
            profile = inspection.assessment,
            certificateBinding = inspection.certificateBinding,
            claimedSigningTime = inspection.claimedSigningTime,
            payload = payload,
            failure = failure,
        )
    }

    fun directAssessment(): XmlXadesTimestampInspection {
        check(scope == XadesUnsignedScope.DIRECT_TIMESTAMP && payload == null)
        return XmlXadesTimestampInspection(
            checks = checks,
            inspection = inspection,
            failure = failure,
            timestamp = unsigned.timestamp,
        )
    }

    fun orderedAssessment(): XmlXadesTimestamps {
        check(scope == XadesUnsignedScope.ORDERED_TIMESTAMPS && payload == null)
        val signed = XmlXadesSignedPrerequisites(checks, inspection, failure)
        return unsigned.timestamp.ordered(signed)
    }
}

private fun XadesUnsignedCapture.issueClassicX(
    signed: XmlXadesSignedPrerequisites,
): XmlClassicXInspection =
    XmlClassicXInspection(
        signedPrerequisites = signed,
        signatureTimestamps = timestamp.ordered(signed),
        validationReferences = references,
        referenceTimestamps = classicX,
    )

private fun DirectTimeInput.ordered(signed: XmlXadesSignedPrerequisites): XmlXadesTimestamps =
    when (this) {
        is DirectTimeInput.Captured ->
            XmlXadesTimestamps.Captured(signed, inputs, signingCertificateDer)
        is DirectTimeInput.Unavailable -> XmlXadesTimestamps.NotCaptured(signed, unavailable())
    }
