package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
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
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.crypto.Sha2

internal data class OfflineOcspReferenceIdentity(
    val responseSha256: String,
    val targetCertificateSha256: String,
    val issuerCertificateSha256: String,
    val responder: OcspReferenceResponder,
    val producedAt: Instant,
)

internal data class OfflineOcspReferenceAssessment(
    val result: OfflineOcspResult,
    val identity: OfflineOcspReferenceIdentity?,
)

internal fun rejected(reason: OfflineOcspRejection): OfflineOcspReferenceAssessment =
    OfflineOcspReferenceAssessment(OfflineOcspResult.Rejected(reason), null)

internal class CapturedOcspEvidence(
    val response: ByteArray,
    val target: ByteArray,
    val issuer: ByteArray,
    private val isIdentityRequested: Boolean,
) {
    fun identify(
        responder: OcspResponder,
        producedAt: Instant,
        checkpoint: () -> Unit,
    ): OfflineOcspReferenceIdentity? {
        if (!isIdentityRequested) return null
        val hashes = ReferenceDigests(checkpoint = checkpoint)
        fun ByteArray.digest() = hashes.digest(Sha2.SHA_256, this).toHexString()
        return OfflineOcspReferenceIdentity(
            responseSha256 = response.digest(),
            targetCertificateSha256 = target.digest(),
            issuerCertificateSha256 = issuer.digest(),
            responder = responder.reference(),
            producedAt = producedAt,
        )
    }
}

/** Evaluate detached evidence under an explicit issuer. The caller establishes issuer trust. */
internal class OfflineOcspResponseAssessor(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    suspend fun assess(
        responseDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
        policy: OfflineOcspPolicy,
    ): OfflineOcspResult =
        captured(
                responseDer = responseDer,
                targetDer = targetCertificateDer,
                issuerDer = issuerCertificateDer,
                policy = policy,
                isIdentityRequested = false,
            )
            .result

    suspend fun assessWithReferenceIdentity(
        responseDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
        policy: OfflineOcspPolicy,
    ): OfflineOcspReferenceAssessment =
        captured(
            responseDer = responseDer,
            targetDer = targetCertificateDer,
            issuerDer = issuerCertificateDer,
            policy = policy,
            isIdentityRequested = true,
        )

    private suspend fun captured(
        responseDer: ByteArray,
        targetDer: ByteArray,
        issuerDer: ByteArray,
        policy: OfflineOcspPolicy,
        isIdentityRequested: Boolean,
    ): OfflineOcspReferenceAssessment {
        currentCoroutineContext().ensureActive()
        if (
            responseDer.size > MAXIMUM_OCSP_RESPONSE_BYTES ||
                targetDer.size > SignedCertificate.MAX_BYTES ||
                issuerDer.size > SignedCertificate.MAX_BYTES
        ) {
            return rejected(OfflineOcspRejection.INPUT_LIMIT)
        }
        val input =
            CapturedOcspEvidence(
                response = responseDer.copyOf(),
                target = targetDer.copyOf(),
                issuer = issuerDer.copyOf(),
                isIdentityRequested = isIdentityRequested,
            )
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            val result =
                withPathStatus({ rejected(it.ocspRejection()) }) {
                    evaluate(input, policy, worker::ensureActive)
                }
            worker.ensureActive()
            result
        }
    }

    private fun evaluate(
        input: CapturedOcspEvidence,
        policy: OfflineOcspPolicy,
        checkpoint: () -> Unit,
    ): OfflineOcspReferenceAssessment =
        try {
            when (val envelope = OcspResponseEnvelopeReader.read(input.response, checkpoint)) {
                is OcspResponseEnvelope.Failed -> {
                    OfflineOcspReferenceAssessment(
                        OfflineOcspResult.Unavailable(envelope.status.reason()),
                        null,
                    )
                }
                is OcspResponseEnvelope.Basic -> {
                    val basic = BasicOcspResponseReader.read(envelope, checkpoint)
                    OcspAuthentication(input, policy, checkpoint).assess(basic)
                }
            }
        } catch (failure: TimestampResponseException) {
            rejected(failure.reason.ocspRejection())
        }
}

private fun OcspProcessingFailure.reason(): OfflineOcspUnavailableReason =
    when (this) {
        OcspProcessingFailure.MALFORMED_REQUEST -> OfflineOcspUnavailableReason.MALFORMED_REQUEST
        OcspProcessingFailure.INTERNAL_ERROR -> OfflineOcspUnavailableReason.INTERNAL_ERROR
        OcspProcessingFailure.TRY_LATER -> OfflineOcspUnavailableReason.TRY_LATER
        OcspProcessingFailure.SIGNATURE_REQUIRED -> OfflineOcspUnavailableReason.SIGNATURE_REQUIRED
        OcspProcessingFailure.UNAUTHORIZED -> OfflineOcspUnavailableReason.UNAUTHORIZED
    }

private val pathRejections =
    mapOf(
        CertificatePathStatus.INPUT_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        CertificatePathStatus.UNSUPPORTED_ALGORITHM to OfflineOcspRejection.UNSUPPORTED_ALGORITHM,
        CertificatePathStatus.DISALLOWED_KEY to OfflineOcspRejection.UNSUPPORTED_ALGORITHM,
        CertificatePathStatus.EXECUTION_FAILURE to OfflineOcspRejection.PROVIDER_FAILURE,
        CertificatePathStatus.INVALID_SIGNATURE to OfflineOcspRejection.INVALID_SIGNATURE,
    )

private val responseRejections =
    mapOf(
        TimestampResponseRejection.UNSUPPORTED_ALGORITHM to
            OfflineOcspRejection.UNSUPPORTED_ALGORITHM,
        TimestampResponseRejection.INPUT_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.TOKEN_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.CERTIFICATE_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.DEPTH_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.NODE_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.MATERIALIZATION_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
    )

private fun CertificatePathStatus.ocspRejection() =
    pathRejections[this] ?: OfflineOcspRejection.INVALID_EVIDENCE

private fun TimestampResponseRejection.ocspRejection() =
    responseRejections[this] ?: OfflineOcspRejection.INVALID_EVIDENCE
