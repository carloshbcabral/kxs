package kotlinxmlsigner.evidence.certificate

import java.math.BigInteger
import java.security.MessageDigest
import javax.security.auth.x500.X500Principal
import kotlin.time.Instant
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * Assesses one complete direct X.509 CRL from the caller-selected issuer. The supplied CRL and
 * target certificate must both authenticate under that issuer. This operation makes no network
 * requests and does not consult the device trust store.
 *
 * The profile supports unscoped direct CRLs signed with RSA and SHA-256. Delta and indirect lists
 * require a separate assessment. The worker dispatcher must execute off Android Main.
 */
public class OfflineCrlAssessor(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Assesses the caller's CRL at the exact [evaluationTime]. Captures the CRL (at most 131,072
     * bytes) and the target and issuer certificates (at most 16,384 bytes each) before dispatch.
     * Cancellation is checked between synchronous platform calls.
     */
    public suspend fun assess(
        crlDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
        evaluationTime: Instant,
    ): OfflineCrlResult =
        withCapturedEvidence(
            crlDer = crlDer,
            targetDer = targetCertificateDer,
            issuerDer = issuerCertificateDer,
            rejected = { OfflineCrlResult.Rejected(it) },
        ) { captured, checkpoint ->
            DirectCrlStatusAssessment.assess(
                    evidence = captured,
                    evaluationTime = evaluationTime,
                    checkpoint = checkpoint,
                )
                .toOfflineResult(evaluationTime)
        }

    /**
     * Assesses the same bounded CRL, target and issuer snapshot as [assess] and returns the
     * authenticated fields required for matching validation references when available.
     */
    public suspend fun assessWithReferenceIdentity(
        crlDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
        evaluationTime: Instant,
    ): OfflineCrlReferenceAssessment =
        withCapturedEvidence(
            crlDer = crlDer,
            targetDer = targetCertificateDer,
            issuerDer = issuerCertificateDer,
            rejected = { OfflineCrlReferenceAssessment(OfflineCrlResult.Rejected(it), null) },
        ) { captured, checkpoint ->
            val observation =
                DirectCrlStatusAssessment.assess(
                    evidence = captured,
                    evaluationTime = evaluationTime,
                    checkpoint = checkpoint,
                    capturesReferenceFields = true,
                )
            val identity =
                observation.referenceFields?.let { fields ->
                    OfflineCrlReferenceIdentity(
                        source = captured.identify(),
                        issuer = fields.issuer,
                        thisUpdate = observation.thisUpdate,
                        number = fields.number,
                    )
                }
            OfflineCrlReferenceAssessment(observation.toOfflineResult(evaluationTime), identity)
        }

    /**
     * Inspects the signed chronology of one bounded direct list and its entry for the supplied
     * target certificate, independently of any evaluation date.
     *
     * The same authentication and capture bounds as [assess] apply. Success confirms the issuer
     * signatures and agreement on signed fields. The result makes no status, trust, freshness, or
     * proof-of-existence decision.
     */
    public suspend fun inspectChronology(
        crlDer: ByteArray,
        targetCertificateDer: ByteArray,
        issuerCertificateDer: ByteArray,
    ): OfflineCrlChronology =
        withCapturedEvidence(
            crlDer = crlDer,
            targetDer = targetCertificateDer,
            issuerDer = issuerCertificateDer,
            rejected = { OfflineCrlChronology.Rejected(it) },
        ) { captured, checkpoint ->
            val timeline =
                DirectCrlStatusAssessment.inspect(
                    crlDer = captured.crl,
                    targetDer = captured.target,
                    issuerDer = captured.issuer,
                    checkpoint = checkpoint,
                )
            OfflineCrlChronology.Observed(captured.identify(), timeline)
        }

    private suspend fun <T> withCapturedEvidence(
        crlDer: ByteArray,
        targetDer: ByteArray,
        issuerDer: ByteArray,
        rejected: (OfflineCrlRejection) -> T,
        read: (CapturedDirectCrl, () -> Unit) -> T,
    ): T {
        currentCoroutineContext().ensureActive()
        if (
            crlDer.size > DIRECT_CRL_BYTES ||
                targetDer.size > CERTIFICATE_BYTES ||
                issuerDer.size > CERTIFICATE_BYTES
        ) {
            return rejected(OfflineCrlRejection.INPUT_LIMIT)
        }
        val captured =
            CapturedDirectCrl(
                crl = crlDer.copyOf(),
                target = targetDer.copyOf(),
                issuer = issuerDer.copyOf(),
            )
        return withContext(workerDispatcher) {
            val worker = coroutineContext
            val result =
                try {
                    read(captured, worker::ensureActive)
                } catch (failure: PathRejection) {
                    rejected(failure.status.toCrlRejection())
                }
            worker.ensureActive()
            result
        }
    }

    private fun CapturedDirectCrl.identify(): OfflineCrlEvidenceIdentity {
        val digest = MessageDigest.getInstance("SHA-256")
        return OfflineCrlEvidenceIdentity(
            crlSha256 = digest.digest(crl).toHexString(),
            targetCertificateSha256 = digest.digest(target).toHexString(),
            issuerCertificateSha256 = digest.digest(issuer).toHexString(),
        )
    }
}

internal data class CapturedDirectCrl(
    val crl: ByteArray,
    val target: ByteArray,
    val issuer: ByteArray,
)

/** An offline CRL decision and its optional identity for matching validation references. */
// Library-issued values retain controlled construction and an explicit public ABI.
@Suppress("detekt.UseDataClass")
public class OfflineCrlReferenceAssessment
internal constructor(
    /** The status decision under the supplied target, issuer and evaluation time. */
    public val result: OfflineCrlResult,
    /** The reference identity of an authenticated, applicable CRL when available. */
    public val identity: OfflineCrlReferenceIdentity?,
)

/** Signed CRL fields and the hashes of the exact evidence snapshots assessed together. */
// Library-issued values retain controlled construction and an explicit public ABI.
@Suppress("detekt.UseDataClass")
public class OfflineCrlReferenceIdentity
internal constructor(
    /** SHA-256 identities of the captured CRL, target and issuer DER. */
    public val source: OfflineCrlEvidenceIdentity,
    /** The authenticated issuer distinguished name. */
    public val issuer: X500Principal,
    /** The update time recorded in the signed list. */
    public val thisUpdate: Instant,
    /** The signed CRL number when the extension is present. */
    public val number: BigInteger?,
)

private fun OfflinePathStatus.toCrlRejection(): OfflineCrlRejection =
    crlRejections[this] ?: OfflineCrlRejection.INVALID_EVIDENCE

// The shared path reader reports certificate failures across multiple profiles.
// Only these failures have distinct meanings in the public CRL assessment.
private val crlRejections =
    mapOf(
        OfflinePathStatus.INPUT_LIMIT to OfflineCrlRejection.INPUT_LIMIT,
        OfflinePathStatus.UNRESOLVED_ISSUER to OfflineCrlRejection.ISSUER_MISMATCH,
        OfflinePathStatus.INVALID_CONSTRAINTS to OfflineCrlRejection.CERTIFICATE_CONSTRAINTS,
        OfflinePathStatus.INVALID_SIGNATURE to OfflineCrlRejection.INVALID_SIGNATURE,
        OfflinePathStatus.UNSUPPORTED_ALGORITHM to OfflineCrlRejection.UNSUPPORTED_ALGORITHM,
        OfflinePathStatus.DISALLOWED_KEY to OfflineCrlRejection.UNSUPPORTED_ALGORITHM,
        OfflinePathStatus.UNSUPPORTED_CONFIGURATION to OfflineCrlRejection.UNSUPPORTED_PROFILE,
    )
