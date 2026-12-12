package kotlinxmlsigner.evidence.certificate

import kotlin.time.Duration
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedEmbeddedTimestamp
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.internal.certificate.CertificatePaths
import kotlinxmlsigner.internal.certificate.PathInputs
import kotlinxmlsigner.internal.certificate.withPathStatus

/**
 * Binds the exact CMS signer to a caller-supplied, leaf-first path and explicit trust anchors. No
 * certificate discovery, online checks or automatic acceptance of the asserted time occurs.
 */
internal class OfflineTimestampPathAssessor(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /** The explicit caller instant is independent of the authenticated genTime assertion. */
    suspend fun assess(
        authenticated: AuthenticatedTimestampResponse,
        orderedPath: List<ByteArray>,
        explicitAnchors: List<ByteArray>,
        validationTime: Instant,
    ): OfflinePathResult {
        currentCoroutineContext().ensureActive()
        val (status, acceptedPath) =
            assessSigner(
                signer = authenticated.signerCertificateDer,
                orderedPath = orderedPath,
                explicitAnchors = explicitAnchors,
                validationTime = validationTime,
            )
        return OfflinePathResult(
            path = status,
            validationTime = validationTime,
            authenticated = authenticated,
            acceptedPathEvidence = acceptedPath,
        )
    }

    /**
     * Assesses a supplied leaf-first path for an authenticated embedded CMS timestamp.
     *
     * [orderedPath] begins with the exact certificate authenticated by the CMS and excludes
     * [explicitAnchors]. [validationTime] is an independent caller instant. The constraints and
     * boundaries documented for [assess] apply to this operation. The result records path
     * acceptance and preserves the original authenticated token for subsequent policy checks.
     *
     * @throws kotlinx.coroutines.CancellationException on caller cancellation.
     */
    suspend fun assessEmbedded(
        authenticated: AuthenticatedEmbeddedTimestamp,
        orderedPath: List<ByteArray>,
        explicitAnchors: List<ByteArray>,
        validationTime: Instant,
    ): EmbeddedTimestampPathAssessment {
        currentCoroutineContext().ensureActive()
        val (status, acceptedPath) =
            assessSigner(
                signer = authenticated.signerCertificateDer,
                orderedPath = orderedPath,
                explicitAnchors = explicitAnchors,
                validationTime = validationTime,
            )
        return EmbeddedTimestampPathAssessment(
            authenticated = authenticated,
            validationTime = validationTime,
            status = status,
            acceptedPathEvidence = acceptedPath,
        )
    }

    /**
     * Evaluates supplied revocation objects against each exact issuer-bound path position.
     *
     * Status evaluation uses the original [EmbeddedTimestampPathAssessment.validationTime]. Capture
     * of all bounded source bytes finishes before the first worker dispatch. At most one source of
     * each type per path position is accepted. Absence and typed rejection are retained per source.
     * Path rejection yields an unassessed result. No network or status discovery occurs. This
     * operation leaves historical evidence policy and trusted time separate.
     *
     * @throws IllegalArgumentException for duplicate or invalid positions or an invalid age.
     * @throws kotlinx.coroutines.CancellationException on caller cancellation.
     */
    suspend fun assessEmbeddedRevocation(
        assessment: EmbeddedTimestampPathAssessment,
        sources: List<TimestampCertificateStatusSources>,
        maximumOcspAge: Duration,
    ): EmbeddedTimestampRevocationAssessment {
        currentCoroutineContext().ensureActive()
        require(maximumOcspAge.isFinite() && maximumOcspAge >= Duration.ZERO) {
            "The OCSP maximum age must be finite and nonnegative."
        }
        val observations =
            TimestampPathRevocationObserver(PathRevocationEvidenceObserver(workerDispatcher))
                .observe(assessment, sources, maximumOcspAge)
        return EmbeddedTimestampRevocationAssessment(observations)
    }

    /**
     * Inspects a direct CRL for one non-anchor certificate in an accepted embedded timestamp path.
     *
     * The certificate and issuer come from the original accepted path, including its explicit
     * anchor when that anchor issued the selected certificate. A rejected path yields an unassessed
     * result. The chronology is independent of applicability at the path date.
     *
     * @throws IllegalArgumentException for a negative index or an index outside an accepted path.
     * @throws kotlinx.coroutines.CancellationException on caller cancellation.
     */
    suspend fun inspectEmbeddedCrlChronology(
        assessment: EmbeddedTimestampPathAssessment,
        pathIndex: Int,
        crlDer: ByteArray,
    ): EmbeddedTimestampCrlChronology {
        currentCoroutineContext().ensureActive()
        require(pathIndex >= 0) { "Expected a nonnegative path index." }
        val path = assessment.acceptedPathEvidence
        val chronology = path?.let { acceptedPath ->
            require(pathIndex < acceptedPath.certificateCount) {
                "Expected a non-anchor path certificate index."
            }
            OfflineCrlAssessor(workerDispatcher)
                .inspectChronology(
                    crlDer = crlDer,
                    targetCertificateDer = acceptedPath.copyCertificate(pathIndex),
                    issuerCertificateDer = acceptedPath.copyIssuer(pathIndex),
                )
        }
        return EmbeddedTimestampCrlChronology(assessment, pathIndex, chronology)
    }

    /**
     * Evaluates the explicit [requiredSources] in certificate path order.
     *
     * Applicable authenticated revocation is retained under any requirement. A requirement for each
     * non-anchor certificate is needed when the path was assessed. The generation-time relation
     * retains the exact authenticated fraction. Historical proof and trusted-time acceptance are
     * separate from this evaluation.
     */
    fun evaluateEmbeddedRequirements(
        assessment: EmbeddedTimestampRevocationAssessment,
        requiredSources: List<RequiredRevocationSources>,
    ): EmbeddedTimestampRequirementsResult = assessment.evaluate(requiredSources)

    private suspend fun assessSigner(
        signer: ByteArray,
        orderedPath: List<ByteArray>,
        explicitAnchors: List<ByteArray>,
        validationTime: Instant,
    ): Pair<OfflinePathStatus, AcceptedPathEvidence?> {
        val caller = currentCoroutineContext()
        caller.ensureActive()
        return withPathStatus(
            rejected = { status ->
                caller.ensureActive()
                status to null
            },
        ) {
            val inputs =
                PathInputs(
                    signer = signer,
                    path = orderedPath,
                    anchors = explicitAnchors,
                    caller = caller,
                )
            caller.ensureActive()
            withContext(workerDispatcher) {
                val worker = coroutineContext
                val selected =
                    CertificatePaths(worker::ensureActive).acceptedAnchor(inputs, validationTime)
                worker.ensureActive()
                OfflinePathStatus.PATH_ACCEPTED to
                    AcceptedPathEvidence(inputs, selected, validationTime)
            }
        }
    }
}
