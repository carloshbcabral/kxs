package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadCoverage
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureFailure

/** Admission never rewrites the separate engine result's completed cryptographic states. */
internal data class SignaturePayloadAdmissionResult(
    val coverage: XmlPayloadCoverage,
    val payload: XmlProtectedPayload?,
)

internal fun mismatchingPayload(failure: XmlSignatureFailure): SignaturePayloadAdmissionResult =
    SignaturePayloadAdmissionResult(
        coverage = XmlPayloadCoverage(XmlPayloadCoverageState.MISMATCH, failure, null),
        payload = null,
    )
