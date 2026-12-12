package kotlinxmlsigner.evidence.certificate

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.internal.certificate.CertificatePathStatus
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.certificate.withPathStatus

internal enum class OcspRequestRejection {
    INPUT_LIMIT,
    STRUCTURE_LIMIT,
    INVALID_CERTIFICATE,
    UNSUPPORTED_ALGORITHM,
    PROVIDER_FAILURE,
}

internal class OcspRequestException(val reason: OcspRequestRejection) :
    IllegalArgumentException("OCSP request rejected: ${reason.name}.")

/** Issue a bounded, unsigned request. The caller selects the issuer and establishes trust. */
internal class OcspRequestCodec(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    suspend fun encodeSha256(
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
    ): ByteArray {
        currentCoroutineContext().ensureActive()
        if (
            targetCertificateDer.size > SignedCertificate.MAX_BYTES ||
                issuerCertificateDer.size > SignedCertificate.MAX_BYTES
        ) {
            throw OcspRequestException(OcspRequestRejection.INPUT_LIMIT)
        }
        val target = targetCertificateDer.copyOf()
        val issuer = issuerCertificateDer.copyOf()
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            withPathStatus(::rejectInput) {
                try {
                    OcspSha256Request.encode(
                        targetCertificate = target,
                        issuerCertificate = issuer,
                        checkpoint = worker::ensureActive,
                    )
                } catch (failure: TimestampResponseException) {
                    rejectWire(failure.reason)
                }
            }
        }
    }

    private fun rejectWire(reason: TimestampResponseRejection): Nothing {
        val isLimit =
            reason == TimestampResponseRejection.DEPTH_LIMIT ||
                reason == TimestampResponseRejection.NODE_LIMIT
        val rejection =
            if (isLimit) {
                OcspRequestRejection.STRUCTURE_LIMIT
            } else {
                OcspRequestRejection.INVALID_CERTIFICATE
            }
        throw OcspRequestException(rejection)
    }

    private fun rejectInput(status: CertificatePathStatus): Nothing {
        throw OcspRequestException(
            requestFailures[status] ?: OcspRequestRejection.INVALID_CERTIFICATE,
        )
    }
}

// Other path failures indicate malformed or inadmissible certificate inputs.
private val requestFailures =
    mapOf(
        CertificatePathStatus.INPUT_LIMIT to OcspRequestRejection.STRUCTURE_LIMIT,
        CertificatePathStatus.EXECUTION_FAILURE to OcspRequestRejection.PROVIDER_FAILURE,
        CertificatePathStatus.UNSUPPORTED_ALGORITHM to OcspRequestRejection.UNSUPPORTED_ALGORITHM,
    )
