package kotlinxmlsigner.privatecoverage.dev9gap

import kotlinxmlsigner.XmlDetachedSignatureChecked
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerification

private const val GAP_C14N11: String = "http://www.w3.org/2006/12/xml-c14n11"

internal fun assertGapExpected(expected: GapExpected, result: XmlSignatureVerification) {
    if (expected == GapExpected.VALID) {
        assertAdmitted(result)
        return
    }
    check(result is XmlSignatureRejected)
    val failure = result.failure
    when (expected) {
        GapExpected.SIGNATURE_SELECTION ->
            check(
                failure is XmlSignatureFailure.Signature &&
                    failure.reason == XmlSignatureRejection.SIGNATURE_SELECTION,
            )
        GapExpected.RECEIPT_EVENT_LIMIT ->
            check(
                failure is XmlSignatureFailure.Receipt &&
                    failure.reason == XmlSignatureReceiptRejection.EVENT_LIMIT,
            )
        GapExpected.REFERENCE_ID_LIMIT ->
            check(
                failure is XmlSignatureFailure.Reference &&
                    failure.reason == XmlSignatureReferenceRejection.ID_LIMIT,
            )
        GapExpected.REFERENCE_SELECTION_LIMIT ->
            check(
                failure is XmlSignatureFailure.Reference &&
                    failure.reason == XmlSignatureReferenceRejection.SELECTION_LIMIT,
            )
        GapExpected.REFERENCE_MALFORMED ->
            check(
                failure is XmlSignatureFailure.Reference &&
                    failure.reason == XmlSignatureReferenceRejection.MALFORMED_REFERENCE,
            )
        GapExpected.VALID -> error("The positive case must use its complete admission assertions.")
    }
    // Rejected operations have no checked snapshot or protected-payload field by the closed API.
    check(!gapHasPayload(result))
}

private fun assertAdmitted(result: XmlSignatureVerification) {
    check(result is XmlSignatureChecked)
    check(result.signature == XmlSignatureCheckState.VALID)
    check(result.integrity == XmlSignatureCheckState.VALID)
    check(result.references.size == 1)
    val reference = result.references.single()
    check(reference.state == XmlSignatureCheckState.VALID && reference.failure == null)
    check(result.coverage.state == XmlPayloadCoverageState.MATCH && result.coverage.failure == null)
    val payload = checkNotNull(result.payload)
    check(payload.referenceIndex == 0 && payload.canonicalization.uri == GAP_C14N11)
    val location = payload.root.observedLocation
    check(location.elementPath == listOf(GAP_PAYLOAD_CHILD))
    check(location.expectedName.namespaceUri == GAP_PAYLOAD_NS)
    check(location.expectedName.localName == "Payload")
    val parent = checkNotNull(location.expectedParentName)
    check(parent.namespaceUri == GAP_ENV_NS && parent.localName == "Envelope")
    val assessments = result.assessments
    check(assessments.signerTrust == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(assessments.certificatePath == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(assessments.revocation == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(assessments.time == XmlSignatureAssessmentState.NOT_ASSESSED)
    check(assessments.profile == XmlSignatureAssessmentState.NOT_ASSESSED)
}

internal fun gapHasPayload(result: XmlSignatureVerification): Boolean =
    when (result) {
        is XmlDetachedSignatureChecked ->
            error("A same-document-only control returned detached octets.")
        is XmlSignatureChecked -> result.payload != null
        is XmlSignatureRejected -> false
    }

internal fun gapObservedCode(result: XmlSignatureVerification): String =
    when (result) {
        is XmlDetachedSignatureChecked ->
            error("A same-document-only control returned detached octets.")
        is XmlSignatureChecked ->
            "CHECKED.${result.signature}.${result.integrity}.${result.coverage.state}"
        is XmlSignatureRejected -> failureCode(result.failure)
    }

private fun failureCode(failure: XmlSignatureFailure): String =
    when (failure) {
        is XmlSignatureFailure.Xml -> "XML.${failure.reason}"
        is XmlSignatureFailure.Signature -> "SIGNATURE.${failure.reason}"
        is XmlSignatureFailure.Reference -> "REFERENCE.${failure.reason}"
        is XmlSignatureFailure.Receipt -> "RECEIPT.${failure.reason}"
        is XmlSignatureFailure.Coverage -> "COVERAGE.${failure.reason}"
    }
