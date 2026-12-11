package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlPayloadCoverage
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureFailure

/** Admission never rewrites the separate engine result's completed cryptographic states. */
internal data class SignaturePayloadAdmissionResult(
    val coverage: XmlPayloadCoverage,
    val payload: XmlProtectedPayload?,
)

/**
 * Internal control flow contains only a closed safe reason and is not exposed as a native cause.
 */
internal class PayloadCoverageException(val reason: XmlPayloadCoverageRejection) :
    IllegalArgumentException("Required payload coverage did not match.")

internal fun rejectPayloadCoverage(reason: XmlPayloadCoverageRejection): Nothing =
    throw PayloadCoverageException(reason)

internal fun mismatchingPayload(failure: XmlSignatureFailure): SignaturePayloadAdmissionResult =
    SignaturePayloadAdmissionResult(
        coverage = XmlPayloadCoverage(XmlPayloadCoverageState.MISMATCH, failure, null),
        payload = null,
    )
