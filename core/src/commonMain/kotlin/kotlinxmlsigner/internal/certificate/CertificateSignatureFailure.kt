package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Exception
import kotlinxmlsigner.internal.signature.rethrowProviderAbort

internal enum class CertificateSignatureRejection {
    INVALID_CERTIFICATE,
    INVALID_ALGORITHM_PARAMETERS,
    UNSUPPORTED_ALGORITHM,
    INVALID_ISSUER_KEY,
    INVALID_SIGNATURE_ENCODING,
    ALGORITHM_UNAVAILABLE,
    PROVIDER_FAILURE,
}

internal class CertificateSignatureException(val reason: CertificateSignatureRejection) :
    IllegalArgumentException("Certificate signature rejected: ${reason.name}.")

internal fun rejectCertificate(
    reason: CertificateSignatureRejection = CertificateSignatureRejection.INVALID_CERTIFICATE,
): Nothing = throw CertificateSignatureException(reason)

internal fun requireCertificate(valid: Boolean) {
    if (!valid) rejectCertificate()
}

/** Keep caller checkpoints outside translation of codec errors. */
internal inline fun <T> certificateDer(operation: () -> T): T =
    try {
        operation()
    } catch (failure: CertificateSignatureException) {
        throw failure
    } catch (failure: Asn1Exception) {
        rethrowProviderAbort(failure)
        rejectCertificate()
    } catch (failure: IllegalArgumentException) {
        rethrowProviderAbort(failure)
        rejectCertificate()
    }
