package kotlinxmlsigner.evidence.certificate

import java.security.MessageDigest
import javax.security.auth.x500.X500Principal
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

internal const val MAXIMUM_OCSP_RESPONSE_BYTES: Int = 131_072

/**
 * Evaluates a supplied, single-target OCSP response under the caller-selected issuer. The result is
 * scoped to this issuer relationship and is separate from path trust. The extension-free response
 * profile requires SHA-256 CertID and RSA/SHA-256 signatures. Delegated responders must carry
 * canonical, noncritical ocsp-nocheck, or the result reports that separate revocation evidence is
 * required.
 *
 * No network resolver or platform trust store is used. The worker dispatcher must execute off
 * Android Main. Cancellation is checked between synchronous native calls.
 */
public class OfflineOcspResponseAssessor(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Assesses a snapshot of the response (at most 131,072 bytes) and supplied target and issuer
     * DER certificates (at most 16,384 bytes each).
     */
    public suspend fun assess(
        responseDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
        policy: OfflineOcspPolicy,
    ): OfflineOcspResult =
        withCapturedEvidence(
            responseDer = responseDer,
            targetDer = targetCertificateDer,
            issuerDer = issuerCertificateDer,
            reject = { OfflineOcspResult.Rejected(it) },
        ) { captured, checkpoint ->
            evaluateOcsp(
                captured = captured,
                policy = policy,
                retainsResponderId = false,
                checkpoint = checkpoint,
            ) { result, _ ->
                result
            }
        }

    /**
     * Assesses the same bounded response, target and issuer snapshot as [assess] and returns the
     * authenticated fields required for matching validation references when available.
     */
    public suspend fun assessWithReferenceIdentity(
        responseDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
        policy: OfflineOcspPolicy,
    ): OfflineOcspReferenceAssessment =
        withCapturedEvidence(
            responseDer = responseDer,
            targetDer = targetCertificateDer,
            issuerDer = issuerCertificateDer,
            reject = { OfflineOcspReferenceAssessment(OfflineOcspResult.Rejected(it), null) },
        ) { captured, checkpoint ->
            evaluateOcsp(
                captured = captured,
                policy = policy,
                retainsResponderId = true,
                checkpoint = checkpoint,
            ) { result, basic ->
                val identity =
                    if (result is OfflineOcspResult.Applicable && basic != null) {
                        captured.identify(basic.referenceResponder(), result.producedAt, checkpoint)
                    } else {
                        null
                    }
                OfflineOcspReferenceAssessment(result, identity)
            }
        }

    private suspend fun <T> withCapturedEvidence(
        responseDer: ByteArray,
        targetDer: ByteArray,
        issuerDer: ByteArray,
        reject: (OfflineOcspRejection) -> T,
        evaluate: (CapturedOcspEvidence, () -> Unit) -> T,
    ): T {
        currentCoroutineContext().ensureActive()
        if (
            responseDer.size > MAXIMUM_OCSP_RESPONSE_BYTES ||
                targetDer.size > CERTIFICATE_BYTES ||
                issuerDer.size > CERTIFICATE_BYTES
        ) {
            return reject(OfflineOcspRejection.INPUT_LIMIT)
        }
        val captured =
            CapturedOcspEvidence(
                response = responseDer.copyOf(),
                target = targetDer.copyOf(),
                issuer = issuerDer.copyOf(),
            )
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            evaluate(captured) { worker.ensureActive() }.also { worker.ensureActive() }
        }
    }
}

private class CapturedOcspEvidence(
    val response: ByteArray,
    val target: ByteArray,
    val issuer: ByteArray,
) {
    fun identify(
        responder: OcspReferenceResponder,
        producedAt: Instant,
        checkpoint: () -> Unit,
    ): OfflineOcspReferenceIdentity {
        val sha256 = MessageDigest.getInstance("SHA-256")
        fun ByteArray.digest(): String {
            checkpoint()
            return sha256.digest(this).toHexString()
        }
        return OfflineOcspReferenceIdentity(
            responseSha256 = response.digest(),
            targetCertificateSha256 = target.digest(),
            issuerCertificateSha256 = issuer.digest(),
            responder = responder,
            producedAt = producedAt,
        )
    }
}

/** An offline response decision and its optional identity for matching validation references. */
// Library-issued values retain controlled construction and an explicit public ABI.
@Suppress("detekt.UseDataClass")
public class OfflineOcspReferenceAssessment
internal constructor(
    /** The status decision under the supplied target, issuer and timing policy. */
    public val result: OfflineOcspResult,
    /** The reference identity of an authenticated, applicable response when available. */
    public val identity: OfflineOcspReferenceIdentity?,
)

/** The captured OCSPResponse, its target pair, and the signed ResponseData fields. */
// Library-issued values retain controlled construction and an explicit public ABI.
@Suppress("detekt.UseDataClass")
public class OfflineOcspReferenceIdentity
internal constructor(
    /** Lowercase SHA-256 digest of the complete outer OCSPResponse DER. */
    public val responseSha256: String,
    /** Lowercase SHA-256 digest of the captured target certificate DER. */
    public val targetCertificateSha256: String,
    /** Lowercase SHA-256 digest of the captured issuer certificate DER. */
    public val issuerCertificateSha256: String,
    /** The responder identifier from the authenticated response. */
    public val responder: OcspReferenceResponder,
    /** The production time recorded in the signed ResponseData. */
    public val producedAt: Instant,
)

/** Choices for the responder identifier in the signed ResponseData. */
public sealed interface OcspReferenceResponder {
    /** A distinguished name carried by the response. */
    // The authenticated projection controls construction and the public ABI.
    @Suppress("detekt.UseDataClass")
    public class ByName
    internal constructor(
        /** The exact distinguished name decoded after response authentication. */
        public val principal: X500Principal,
    ) : OcspReferenceResponder

    /** The exact 20-byte byKey identifier encoded as lowercase hexadecimal. */
    // The authenticated projection controls construction and the public ABI.
    @Suppress("detekt.UseDataClass")
    public class ByKey
    internal constructor(
        /** The signed 20-byte OCSP responder key identifier in lowercase hexadecimal. */
        public val keySha1Hex: String,
    ) : OcspReferenceResponder
}

private fun <T> evaluateOcsp(
    captured: CapturedOcspEvidence,
    policy: OfflineOcspPolicy,
    retainsResponderId: Boolean,
    checkpoint: () -> Unit,
    project: (OfflineOcspResult, BasicOcspResponse?) -> T,
): T =
    try {
        when (val envelope = OcspResponseEnvelopeReader.read(captured.response, checkpoint)) {
            is OcspResponseEnvelope.Failed -> {
                project(OfflineOcspResult.Unavailable(envelope.status.toUnavailableReason()), null)
            }
            is OcspResponseEnvelope.Basic -> {
                val basic = BasicOcspResponseReader.read(envelope, retainsResponderId, checkpoint)
                val result =
                    OcspResponderStatusAssessment.assess(
                            response = basic,
                            targetDer = captured.target,
                            issuerDer = captured.issuer,
                            policy = policy.timingPolicy(),
                            checkpoint = checkpoint,
                        )
                        .toOfflineResult(policy.evaluationTime)
                project(result, basic)
            }
        }
    } catch (failure: TimestampResponseException) {
        project(OfflineOcspResult.Rejected(failure.reason.toOcspRejection()), null)
    } catch (failure: PathRejection) {
        project(
            OfflineOcspResult.Rejected(
                pathRejections[failure.status] ?: OfflineOcspRejection.INVALID_EVIDENCE,
            ),
            null,
        )
    }

private fun OcspProcessingFailure.toUnavailableReason(): OfflineOcspUnavailableReason =
    when (this) {
        OcspProcessingFailure.MALFORMED_REQUEST -> OfflineOcspUnavailableReason.MALFORMED_REQUEST
        OcspProcessingFailure.INTERNAL_ERROR -> OfflineOcspUnavailableReason.INTERNAL_ERROR
        OcspProcessingFailure.TRY_LATER -> OfflineOcspUnavailableReason.TRY_LATER
        OcspProcessingFailure.SIGNATURE_REQUIRED -> OfflineOcspUnavailableReason.SIGNATURE_REQUIRED
        OcspProcessingFailure.UNAUTHORIZED -> OfflineOcspUnavailableReason.UNAUTHORIZED
    }

private fun TimestampResponseRejection.toOcspRejection(): OfflineOcspRejection =
    responseRejections[this] ?: OfflineOcspRejection.INVALID_EVIDENCE

// Shared DER and path readers also serve other protocols. Only these outcomes need a more
// specific OCSP classification. Every other reader failure is rejected as invalid evidence.
private val pathRejections =
    mapOf(
        OfflinePathStatus.INPUT_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        OfflinePathStatus.UNSUPPORTED_ALGORITHM to OfflineOcspRejection.UNSUPPORTED_ALGORITHM,
        OfflinePathStatus.DISALLOWED_KEY to OfflineOcspRejection.UNSUPPORTED_ALGORITHM,
    )

private val responseRejections =
    mapOf(
        TimestampResponseRejection.UNSUPPORTED_ALGORITHM to
            OfflineOcspRejection.UNSUPPORTED_ALGORITHM,
        TimestampResponseRejection.DISALLOWED_KEY to OfflineOcspRejection.UNSUPPORTED_ALGORITHM,
        TimestampResponseRejection.INPUT_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.TOKEN_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.CERTIFICATE_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.DEPTH_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.NODE_LIMIT to OfflineOcspRejection.INPUT_LIMIT,
        TimestampResponseRejection.INVALID_SIGNATURE to OfflineOcspRejection.INVALID_SIGNATURE,
    )
