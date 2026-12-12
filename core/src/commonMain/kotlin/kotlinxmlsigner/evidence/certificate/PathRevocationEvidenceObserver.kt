package kotlinxmlsigner.evidence.certificate

import kotlin.time.Duration
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.crypto.Sha2

/**
 * An observation of one supplied status object for an exact pair in the accepted path.
 *
 * The digest identifies the owned source bytes. It is absent only when the source exceeds its
 * accepted byte limit and is rejected before capture.
 */
internal data class PathRevocationObservation<out Status>(
    val path: AcceptedPathEvidence,
    val targetIndex: Int,
    val sourceSha256: String?,
    val status: Status,
)

private data class RevocationInputLimit<out Status>(val maximumBytes: Int, val exceeded: Status)

private val ocspInputLimit =
    RevocationInputLimit(
        maximumBytes = MAXIMUM_OCSP_RESPONSE_BYTES,
        exceeded = OfflineOcspResult.Rejected(OfflineOcspRejection.INPUT_LIMIT),
    )

private val crlInputLimit =
    RevocationInputLimit(
        maximumBytes = DIRECT_CRL_BYTES,
        exceeded = OfflineCrlResult.Rejected(OfflineCrlRejection.INPUT_LIMIT),
    )

/** Evaluates status at the accepted path's instant using only its selected issuer. */
internal class PathRevocationEvidenceObserver(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val ocsp = OfflineOcspResponseAssessor(workerDispatcher)
    private val crl = OfflineCrlAssessor(workerDispatcher)

    suspend fun observeOcsp(
        path: AcceptedPathEvidence,
        targetIndex: Int,
        responseDer: ByteArray,
        maximumAge: Duration,
    ): PathRevocationObservation<OfflineOcspResult> {
        val policy =
            OfflineOcspPolicy(evaluationTime = path.validationTime, maximumAge = maximumAge)
        return observe(
            path = path,
            targetIndex = targetIndex,
            evidence = responseDer,
            bounds = ocspInputLimit,
        ) { source, target, issuer ->
            ocsp.assess(
                responseDer = source,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
                policy = policy,
            )
        }
    }

    suspend fun observeCrl(
        path: AcceptedPathEvidence,
        targetIndex: Int,
        crlDer: ByteArray,
    ): PathRevocationObservation<OfflineCrlResult> =
        observe(
            path = path,
            targetIndex = targetIndex,
            evidence = crlDer,
            bounds = crlInputLimit,
        ) { source, target, issuer ->
            crl.assess(
                crlDer = source,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
                evaluationTime = path.validationTime,
            )
        }

    private suspend fun <Status> observe(
        path: AcceptedPathEvidence,
        targetIndex: Int,
        evidence: ByteArray,
        bounds: RevocationInputLimit<Status>,
        assess: suspend (source: ByteArray, target: ByteArray, issuer: ByteArray) -> Status,
    ): PathRevocationObservation<Status> {
        currentCoroutineContext().ensureActive()
        val target = path.copyCertificate(targetIndex)
        val issuer = path.copyIssuer(targetIndex)
        if (evidence.size > bounds.maximumBytes) {
            return PathRevocationObservation(
                path = path,
                targetIndex = targetIndex,
                sourceSha256 = null,
                status = bounds.exceeded,
            )
        }
        val source = evidence.copyOf()
        return withContext(workerDispatcher) {
            val status = assess(source, target, issuer)
            ensureActive()
            val digest = ReferenceDigests {
                ensureActive()
            }
                .digest(Sha2.SHA_256, source)
                .toHexString()
            ensureActive()
            PathRevocationObservation(
                path = path,
                targetIndex = targetIndex,
                sourceSha256 = digest,
                status = status,
            )
        }
    }
}
