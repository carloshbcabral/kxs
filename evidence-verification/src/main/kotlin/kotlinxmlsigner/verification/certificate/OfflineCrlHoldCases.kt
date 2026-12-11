package kotlinxmlsigner.verification.certificate

import java.security.MessageDigest
import java.security.cert.CRLReason
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflineCrlAssessor
import kotlinxmlsigner.evidence.certificate.OfflineCrlChronology
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlUnavailableReason

internal class OfflineCrlHoldCases(fixture: (String) -> ByteArray) {
    private val list = fixture("CRL_CERTIFICATE_HOLD.der")
    private val issuer = fixture("CRL_RSA_ISSUER.der")
    private val target = fixture("CRL_RSA_TARGET.der")
    private val assessor = OfflineCrlAssessor()
    private val issued = Instant.parse("2033-01-01T12:00:00Z")
    private val expires = Instant.parse("2033-01-04T00:00:00Z")

    suspend fun observe(): List<String> = buildList {
        val before = issued - 1.nanoseconds
        checkUnavailable(
            assess(before),
            at = before,
            reason = OfflineCrlUnavailableReason.FUTURE_LIST,
        )
        checkHeld(assess(issued), at = issued)
        add("HOLD_APPLICABILITY_BEGINS_AT_THIS_UPDATE")

        val last = expires - 1.nanoseconds
        checkHeld(assess(last), at = last)
        checkUnavailable(
            assess(expires),
            at = expires,
            reason = OfflineCrlUnavailableReason.STALE_LIST,
        )
        add("HOLD_APPLICABILITY_ENDS_AT_NEXT_UPDATE")

        val chronology =
            assessor.inspectChronology(
                crlDer = list,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
            )
        check(chronology is OfflineCrlChronology.Observed && chronology.issuedWithinIssuerValidity)
        check(chronology.thisUpdate == issued && chronology.nextUpdate == expires)
        check(chronology.targetEntryDate == issued && !chronology.hasEntriesAfterThisUpdate)
        val identity = chronology.identity
        check(identity.crlSha256 == sha256(list))
        check(identity.targetCertificateSha256 == sha256(target))
        check(identity.issuerCertificateSha256 == sha256(issuer))
        add("HOLD_CHRONOLOGY_RETAINS_EXACT_ISSUER_AND_ENTRY")
    }

    private suspend fun assess(at: Instant): OfflineCrlResult =
        assessor.assess(
            crlDer = list,
            targetCertificateDer = target,
            issuerCertificateDer = issuer,
            evaluationTime = at,
        )

    private fun checkHeld(result: OfflineCrlResult, at: Instant) {
        check(
            result is OfflineCrlResult.Revoked &&
                result.revocationReason == CRLReason.CERTIFICATE_HOLD,
        )
        check(result.evaluationTime == at && result.revocationTime == issued)
        check(result.thisUpdate == issued && result.nextUpdate == expires)
    }

    private fun checkUnavailable(
        result: OfflineCrlResult,
        at: Instant,
        reason: OfflineCrlUnavailableReason,
    ) {
        check(result is OfflineCrlResult.Unavailable && result.reason == reason)
        check(
            result.evaluationTime == at &&
                result.thisUpdate == issued &&
                result.nextUpdate == expires,
        )
    }
}

private fun sha256(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
