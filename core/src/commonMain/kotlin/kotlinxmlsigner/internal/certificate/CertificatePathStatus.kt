package kotlinxmlsigner.internal.certificate

import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection

/** Offline path outcomes only. No status assesses revocation, purpose or timestamp trust. */
internal enum class CertificatePathStatus {
    PATH_ACCEPTED,
    NO_ANCHORS,
    EMPTY_PATH,
    INPUT_LIMIT,
    INVALID_CERTIFICATE,
    LEAF_MISMATCH,
    LEAF_AS_ANCHOR,
    ANCHOR_IN_PATH,
    DUPLICATE_PATH_CERTIFICATE,
    DUPLICATE_ANCHOR,
    MISORDERED_PATH,
    INCOMPLETE_PATH,
    UNRESOLVED_ISSUER,
    UNTRUSTED_ANCHOR,
    INVALID_CONSTRAINTS,
    INVALID_SIGNATURE,
    NOT_YET_VALID_AT_CALLER_DATE,
    EXPIRED_AT_CALLER_DATE,
    DATE_OUT_OF_RANGE,
    UNSUPPORTED_ALGORITHM,
    DISALLOWED_KEY,
    INVALID_ALGORITHM_PARAMETERS,
    UNSUPPORTED_CONFIGURATION,
    UNEXPECTED_REVOCATION_CHECK,
    EXECUTION_FAILURE,
}

internal class PathFailure(val status: CertificatePathStatus) :
    RuntimeException("Certificate path rejected: ${status.name}.")

internal fun rejectPath(status: CertificatePathStatus): Nothing = throw PathFailure(status)

internal fun requireConstraint(valid: Boolean) {
    if (!valid) rejectPath(CertificatePathStatus.INVALID_CONSTRAINTS)
}

internal fun requireSupported(supported: Boolean) {
    if (!supported) rejectPath(CertificatePathStatus.UNSUPPORTED_CONFIGURATION)
}

internal inline fun assessPath(operation: () -> Unit): CertificatePathStatus =
    withPathStatus({ it }) {
        operation()
        CertificatePathStatus.PATH_ACCEPTED
    }

internal inline fun <T> withPathStatus(
    rejected: (CertificatePathStatus) -> T,
    operation: () -> T,
): T =
    try {
        operation()
    } catch (failure: PathFailure) {
        rejected(failure.status)
    } catch (failure: CertificateSignatureException) {
        rejected(failure.reason.pathStatus())
    } catch (failure: SignatureOperationException) {
        val reason = failure.reason
        rejected(
            when {
                reason == SignatureRejection.ALGORITHM_UNAVAILABLE ->
                    CertificatePathStatus.UNSUPPORTED_ALGORITHM
                reason in keyRejections -> CertificatePathStatus.DISALLOWED_KEY
                else -> CertificatePathStatus.EXECUTION_FAILURE
            },
        )
    }

private val keyRejections =
    setOf(SignatureRejection.KEY_UNUSABLE, SignatureRejection.KEY_SIZE, SignatureRejection.KEY_TYPE)

private fun CertificateSignatureRejection.pathStatus(): CertificatePathStatus =
    when (this) {
        CertificateSignatureRejection.INVALID_CERTIFICATE ->
            CertificatePathStatus.INVALID_CERTIFICATE
        CertificateSignatureRejection.INVALID_ALGORITHM_PARAMETERS ->
            CertificatePathStatus.INVALID_ALGORITHM_PARAMETERS
        CertificateSignatureRejection.UNSUPPORTED_ALGORITHM,
        CertificateSignatureRejection.ALGORITHM_UNAVAILABLE ->
            CertificatePathStatus.UNSUPPORTED_ALGORITHM
        CertificateSignatureRejection.INVALID_ISSUER_KEY -> CertificatePathStatus.DISALLOWED_KEY
        CertificateSignatureRejection.INVALID_SIGNATURE_ENCODING ->
            CertificatePathStatus.INVALID_SIGNATURE
        CertificateSignatureRejection.PROVIDER_FAILURE -> CertificatePathStatus.EXECUTION_FAILURE
    }
