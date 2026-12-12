package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinxmlsigner.internal.certificate.CertificatePathStatus
import kotlinxmlsigner.internal.certificate.CrlReason

internal enum class OfflineCrlUnavailableReason {
    MISSING_NEXT_UPDATE,
    FUTURE_LIST,
    STALE_LIST,
    INCONSISTENT_TIMELINE,
    SIGNER_OUTSIDE_VALIDITY,
}

internal enum class OfflineCrlRejection {
    INPUT_LIMIT,
    INVALID_EVIDENCE,
    ISSUER_MISMATCH,
    CERTIFICATE_CONSTRAINTS,
    INVALID_SIGNATURE,
    UNSUPPORTED_ALGORITHM,
    UNSUPPORTED_PROFILE,
    PROVIDER_FAILURE,
}

private val crlRejections =
    mapOf(
        CertificatePathStatus.INPUT_LIMIT to OfflineCrlRejection.INPUT_LIMIT,
        CertificatePathStatus.UNRESOLVED_ISSUER to OfflineCrlRejection.ISSUER_MISMATCH,
        CertificatePathStatus.INVALID_CONSTRAINTS to OfflineCrlRejection.CERTIFICATE_CONSTRAINTS,
        CertificatePathStatus.INVALID_SIGNATURE to OfflineCrlRejection.INVALID_SIGNATURE,
        CertificatePathStatus.UNSUPPORTED_ALGORITHM to OfflineCrlRejection.UNSUPPORTED_ALGORITHM,
        CertificatePathStatus.DISALLOWED_KEY to OfflineCrlRejection.UNSUPPORTED_ALGORITHM,
        CertificatePathStatus.UNSUPPORTED_CONFIGURATION to OfflineCrlRejection.UNSUPPORTED_PROFILE,
        CertificatePathStatus.EXECUTION_FAILURE to OfflineCrlRejection.PROVIDER_FAILURE,
    )

internal fun CertificatePathStatus.crlRejection(): OfflineCrlRejection =
    crlRejections[this] ?: OfflineCrlRejection.INVALID_EVIDENCE

/** Applicable to one complete list under the supplied issuer only. */
internal sealed interface OfflineCrlResult {
    data class Revoked(
        val evaluationTime: Instant,
        val thisUpdate: Instant,
        val nextUpdate: Instant,
        val revocationTime: Instant,
        val revocationReason: CrlReason?,
    ) : OfflineCrlResult

    data class NotListed(
        val evaluationTime: Instant,
        val thisUpdate: Instant,
        val nextUpdate: Instant,
    ) : OfflineCrlResult

    data class Unavailable(
        val reason: OfflineCrlUnavailableReason,
        val evaluationTime: Instant,
        val thisUpdate: Instant,
        val nextUpdate: Instant?,
    ) : OfflineCrlResult

    data class Rejected(val reason: OfflineCrlRejection) : OfflineCrlResult
}

internal data class OfflineCrlEvidenceIdentity(
    val crlSha256: String,
    val targetCertificateSha256: String,
    val issuerCertificateSha256: String,
)

/** Signed observations only. They do not decide freshness, trust or proof of existence. */
internal sealed interface OfflineCrlChronology {
    data class Observed(
        val identity: OfflineCrlEvidenceIdentity,
        val thisUpdate: Instant,
        val nextUpdate: Instant?,
        val targetEntryDate: Instant?,
        val hasEntriesAfterThisUpdate: Boolean,
        val issuedWithinIssuerValidity: Boolean,
    ) : OfflineCrlChronology

    data class Rejected(val reason: OfflineCrlRejection) : OfflineCrlChronology
}

internal data class OfflineCrlReferenceAssessment(
    val result: OfflineCrlResult,
    val identity: OfflineCrlReferenceIdentity?,
)

internal class OfflineCrlReferenceIdentity(
    val source: OfflineCrlEvidenceIdentity,
    issuer: ByteArray,
    val thisUpdate: Instant,
    val numberHex: String?,
) {
    private val name = issuer.copyOf()
    val issuerDer: ByteArray
        get() = name.copyOf()
}
