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

/**
 * Bounded offline Android certificate-path assessment at an explicit, exact caller date.
 *
 * Path acceptance is distinct from timestamp-time acceptance, revocation and overall evidence
 * trust. Every input certificate is caller-supplied; embedded certificates are never discovered as
 * anchors. [workerDispatcher] must execute off Android Main. Synchronous platform/native calls
 * check cancellation at boundaries, not during their execution. The operation uses only the
 * supplied path and anchors; it does not install providers or consult system roots.
 */
public class OfflineTimestampPathAssessor(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Evaluates a leaf-first, complete ordered path excluding its explicit anchor.
     *
     * [validationTime] is supplied independently of the authenticated genTime. All native-decoded
     * certificate validity intervals are checked against its full precision before JCA Date is
     * used. genTime's exact fraction is retained as an assertion and is not accepted as a trusted
     * time. Explicit anchors use the bounded CA-certificate profile; trust-anchor validity is not
     * evaluated by RFC5280 path validation. No custom checker, provider registration, builder or
     * fetch is used.
     *
     * Missing terminal issuer material cannot always distinguish a wrong anchor from an incomplete
     * path. Such a result is UNRESOLVED_ISSUER, not a fabricated causal diagnosis or successful
     * path.
     *
     * The path and anchor sets each contain at most8 certificates, each complete DER certificate is
     * at most16384bytes, and their combined size is at most131072bytes. Certificate structures have
     * at most4096 actual nodes and depth32. Supported path signatures are SHA256/384/512 with
     * RSA-PKCS1 or ECDSA. All supplied keys must be RSA2048..8192 with an odd exponent in
     * 3..2^32-1, or exact P256/P384/P521 parameters. Other algorithms, including PSS, reject.
     * Explicit anchors with unsupported name/policy constraint inputs reject rather than having
     * those constraints silently ignored. An anchor's self-signature and validity are not path
     * checks. Legacy algorithms and overall trusted-timestamp evaluation are separate capabilities.
     */
    public suspend fun assess(
        authenticated: AuthenticatedTimestampResponse,
        orderedPath: List<ByteArray>,
        explicitAnchors: List<ByteArray>,
        validationTime: Instant,
    ): OfflinePathResult {
        currentCoroutineContext().ensureActive()
        val binding = OfflinePathCapture.binding(authenticated)
        val (status, acceptedPath) =
            assessSigner(
                signer = binding.signer,
                orderedPath = orderedPath,
                explicitAnchors = explicitAnchors,
                validationTime = validationTime,
            )
        return OfflinePathResult(
            path = status,
            validationTime = validationTime,
            binding = binding,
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
    public suspend fun assessEmbedded(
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
    public suspend fun assessEmbeddedRevocation(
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
    public suspend fun inspectEmbeddedCrlChronology(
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
    public fun evaluateEmbeddedRequirements(
        assessment: EmbeddedTimestampRevocationAssessment,
        requiredSources: List<RequiredRevocationSources>,
    ): EmbeddedTimestampRequirementsResult =
        EmbeddedTimestampRequirementsResult(
            assessment = assessment,
            result = TimestampPathRequirements.evaluate(assessment.observations, requiredSources),
        )

    private suspend fun assessSigner(
        signer: ByteArray,
        orderedPath: List<ByteArray>,
        explicitAnchors: List<ByteArray>,
        validationTime: Instant,
    ): Pair<OfflinePathStatus, AcceptedPathEvidence?> {
        val caller = currentCoroutineContext()
        caller.ensureActive()
        val snapshot =
            try {
                OfflinePathCapture.inputs(
                    path = orderedPath,
                    anchors = explicitAnchors,
                    date = validationTime,
                    checkpoint = { caller.ensureActive() },
                )
            } catch (failure: PathRejection) {
                caller.ensureActive()
                return failure.status to null
            }
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            val outcome = platformAcceptedPath {
                OfflinePathEngine.assess(signer, snapshot) { worker.ensureActive() }
            }
            worker.ensureActive()
            outcome
        }
    }
}
