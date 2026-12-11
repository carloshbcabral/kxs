package kotlinxmlsigner.evidence.certificate

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.responseNative

/** Encodes bounded, unsigned OCSP requests without contacting a responder. */
public class OcspRequestCodec(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Encodes one SHA-256 CertID from caller-supplied DER certificates. It uses the target's
     * encoded issuer name and serial and the issuer's subject public-key bits. The caller selects
     * the issuer. This operation does not establish an issuer relationship or a revocation result.
     *
     * Each certificate must be at most 16,384 bytes. Inputs are snapshotted before dispatch and the
     * result belongs to the caller. The worker dispatcher must run off Android Main.
     */
    // The OCSP API reports its own stable reason without retaining the parser exception.
    @Suppress("detekt.SwallowedException")
    public suspend fun encodeSha256(
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
    ): ByteArray {
        currentCoroutineContext().ensureActive()
        if (
            targetCertificateDer.size > CERTIFICATE_BYTES ||
                issuerCertificateDer.size > CERTIFICATE_BYTES
        ) {
            throw OcspRequestException(OcspRequestRejection.INPUT_LIMIT)
        }
        val target = targetCertificateDer.copyOf()
        val issuer = issuerCertificateDer.copyOf()
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            try {
                responseNative(TimestampResponseRejection.INVALID_DER) {
                    OcspSha256Request.encode(
                        targetCertificate = target,
                        issuerCertificate = issuer,
                    ) {
                        worker.ensureActive()
                    }
                }
            } catch (failure: TimestampResponseException) {
                val reason = failure.reason
                val rejection =
                    if (
                        reason == TimestampResponseRejection.DEPTH_LIMIT ||
                            reason == TimestampResponseRejection.NODE_LIMIT
                    ) {
                        OcspRequestRejection.STRUCTURE_LIMIT
                    } else {
                        OcspRequestRejection.INVALID_CERTIFICATE
                    }
                throw OcspRequestException(rejection)
            }
        }
    }
}
