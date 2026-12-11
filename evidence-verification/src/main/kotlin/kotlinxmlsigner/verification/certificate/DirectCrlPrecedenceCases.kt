package kotlinxmlsigner.verification.certificate

import java.security.MessageDigest
import java.security.cert.CRLReason
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflineCrlAssessor
import kotlinxmlsigner.evidence.certificate.OfflineCrlChronology
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlUnavailableReason

internal suspend fun observeDirectCrlPrecedence(load: (String) -> ByteArray): List<String> =
    DirectCrlPrecedenceCases(load).observe()

private class DirectCrlPrecedenceCases(load: (String) -> ByteArray) {
    private val original = load("CRL_RSA_ISSUER.der")
    private val renewed = load("CRL_RSA_RENEWED_ISSUER.der")
    private val target = load("CRL_RSA_TARGET.der")
    private val hold = load("CRL_CERTIFICATE_HOLD.der")
    private val datedIssuer = load("ISSUER.der")
    private val datedTarget = load("LISTED.der")
    private val noNextUpdate = load("NO_NEXT_UPDATE_LISTED.der")
    private val assessor = OfflineCrlAssessor()
    private val thisUpdate = Instant.parse("2033-01-01T12:00:00Z")
    private val nextUpdate = Instant.parse("2033-01-04T00:00:00Z")
    private val renewedNotBefore = Instant.parse("2033-01-02T00:00:00Z")

    suspend fun observe(): List<String> {
        compareChronology()
        compareApplicabilityAtRenewal()
        val before = thisUpdate - 1.nanoseconds
        requireUnavailable(
            assessHold(renewed, before),
            OfflineCrlUnavailableReason.FUTURE_LIST,
            before,
        )
        requireUnavailable(
            assessHold(renewed, nextUpdate),
            OfflineCrlUnavailableReason.STALE_LIST,
            nextUpdate,
        )
        observeNoNextUpdateAfterExpiry()
        return listOf(
            "RENEWED_SIGNER_PRESERVES_CHRONOLOGY_AND_CHANGES_ISSUER_IDENTITY",
            "RENEWAL_AT_NOT_BEFORE_DOES_NOT_EXTEND_VALIDITY_BACKWARD",
            "FUTURE_LIST_PRECEDES_SIGNER_VALIDITY",
            "EXCLUSIVE_NEXT_UPDATE_PRECEDES_SIGNER_VALIDITY",
            "MISSING_NEXT_UPDATE_PRECEDES_SIGNER_EXPIRY",
        )
    }

    private suspend fun compareChronology() {
        val historical = inspectHold(original)
        val replacement = inspectHold(renewed)
        for (chronology in listOf(historical, replacement)) {
            check(chronology.thisUpdate == thisUpdate && chronology.nextUpdate == nextUpdate)
            check(chronology.targetEntryDate == thisUpdate && !chronology.hasEntriesAfterThisUpdate)
            check(chronology.identity.crlSha256 == sha256(hold))
            check(chronology.identity.targetCertificateSha256 == sha256(target))
        }
        check(historical.issuedWithinIssuerValidity && !replacement.issuedWithinIssuerValidity)
        check(historical.identity.issuerCertificateSha256 == sha256(original))
        check(replacement.identity.issuerCertificateSha256 == sha256(renewed))
    }

    private suspend fun compareApplicabilityAtRenewal() {
        val historical = assessHold(original, renewedNotBefore)
        check(historical is OfflineCrlResult.Revoked)
        check(
            historical.evaluationTime == renewedNotBefore &&
                historical.revocationTime == thisUpdate,
        )
        check(historical.thisUpdate == thisUpdate && historical.nextUpdate == nextUpdate)
        check(historical.revocationReason == CRLReason.CERTIFICATE_HOLD)
        requireUnavailable(
            value = assessHold(renewed, renewedNotBefore),
            reason = OfflineCrlUnavailableReason.SIGNER_OUTSIDE_VALIDITY,
            at = renewedNotBefore,
        )
    }

    private suspend fun observeNoNextUpdateAfterExpiry() {
        val late = Instant.parse("2027-02-19T08:47:37Z") + 1.nanoseconds
        val expectedIssue = Instant.parse("2026-11-21T09:15:08Z")
        val value =
            assessor.assess(
                crlDer = noNextUpdate,
                targetCertificateDer = datedTarget,
                issuerCertificateDer = datedIssuer,
                evaluationTime = late,
            )
        check(
            value is OfflineCrlResult.Unavailable &&
                value.reason == OfflineCrlUnavailableReason.MISSING_NEXT_UPDATE,
        )
        check(
            value.evaluationTime == late &&
                value.thisUpdate == expectedIssue &&
                value.nextUpdate == null,
        )
    }

    private suspend fun inspectHold(issuer: ByteArray): OfflineCrlChronology.Observed {
        val result =
            assessor.inspectChronology(
                crlDer = hold,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
            )
        check(result is OfflineCrlChronology.Observed)
        return result
    }

    private suspend fun assessHold(issuer: ByteArray, at: Instant): OfflineCrlResult =
        assessor.assess(
            crlDer = hold,
            targetCertificateDer = target,
            issuerCertificateDer = issuer,
            evaluationTime = at,
        )

    private fun requireUnavailable(
        value: OfflineCrlResult,
        reason: OfflineCrlUnavailableReason,
        at: Instant,
    ) {
        check(value is OfflineCrlResult.Unavailable && value.reason == reason)
        check(
            value.evaluationTime == at &&
                value.thisUpdate == thisUpdate &&
                value.nextUpdate == nextUpdate,
        )
    }
}

private fun sha256(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
