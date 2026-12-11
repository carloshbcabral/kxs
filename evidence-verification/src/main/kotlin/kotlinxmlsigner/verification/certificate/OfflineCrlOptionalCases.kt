package kotlinxmlsigner.verification.certificate

import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflineCrlAssessor
import kotlinxmlsigner.evidence.certificate.OfflineCrlChronology
import kotlinxmlsigner.evidence.certificate.OfflineCrlRejection
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlUnavailableReason

internal class OfflineCrlOptionalCases(load: (String) -> ByteArray) {
    private val empty = load("DIRECT_EMPTY.der")
    private val reasonless = load("DIRECT_REVOKED_WITHOUT_REASON.der")
    private val complete = load("DIRECT_COMPLETE.der")
    private val target = load("LISTED.der")
    private val issuer = load("ISSUER.der")
    private val otherCa = load("OTHER_CA.der")
    private val listedWithoutNextUpdate = load("NO_NEXT_UPDATE_LISTED.der")
    private val emptyWithoutNextUpdate = load("NO_NEXT_UPDATE_EMPTY.der")
    private val signedEntryTime = Instant.parse("2026-11-21T09:13:08Z")
    private val optionalListIssue = Instant.parse("2026-11-21T09:15:08Z")
    private val assessor = OfflineCrlAssessor()

    suspend fun observe(): List<String> =
        observeEmptyList() +
            observeReasonlessEntry() +
            observeIssuerBoundaries() +
            observeMissingNextUpdate()

    private suspend fun observeEmptyList(): List<String> {
        val issued = Instant.parse("2026-11-21T09:12:08Z")
        val expires = signedEntryTime
        val first = assess(list = empty, at = issued)
        check(first is OfflineCrlResult.NotListed)
        check(first.evaluationTime == issued)
        check(first.thisUpdate == issued && first.nextUpdate == expires)

        val last = expires - 1.nanoseconds
        val final = assess(list = empty, at = last)
        check(final is OfflineCrlResult.NotListed)
        check(final.evaluationTime == last)
        check(final.thisUpdate == issued && final.nextUpdate == expires)
        checkStale(assess(list = empty, at = expires), issued = issued, expires = expires)

        return listOf(
            "EMPTY_DIRECT_LIST_AT_THIS_UPDATE_NOT_LISTED_WITH_EXACT_SIGNED_TIMES",
            "EMPTY_DIRECT_LIST_ONE_NS_BEFORE_NEXT_UPDATE_NOT_LISTED",
            "EMPTY_DIRECT_LIST_AT_NEXT_UPDATE_STALE_LIST",
        )
    }

    private suspend fun observeReasonlessEntry(): List<String> {
        val issued = optionalListIssue
        val expires = Instant.parse("2026-11-28T09:15:08Z")
        val revokedAt = signedEntryTime
        val revoked = assess(list = reasonless, at = issued)
        check(revoked is OfflineCrlResult.Revoked)
        check(revoked.evaluationTime == issued)
        check(revoked.thisUpdate == issued && revoked.nextUpdate == expires)
        check(revoked.revocationTime == revokedAt && revoked.revocationReason == null)
        checkStale(assess(list = reasonless, at = expires), issued = issued, expires = expires)

        return listOf(
            "REASONLESS_ENTRY_AT_THIS_UPDATE_REVOKED_WITH_EXACT_SIGNED_TIME_AND_NULL_REASON",
            "REASONLESS_ENTRY_AT_NEXT_UPDATE_STALE_LIST",
        )
    }

    private suspend fun observeIssuerBoundaries(): List<String> {
        val at = Instant.parse("2026-11-21T09:14:08Z")
        val wrongCa = assess(list = complete, at = at, selectedIssuer = otherCa)
        check(
            wrongCa is OfflineCrlResult.Rejected &&
                wrongCa.reason == OfflineCrlRejection.ISSUER_MISMATCH,
        )
        val nonCa = assess(list = complete, at = at, selectedIssuer = target)
        check(
            nonCa is OfflineCrlResult.Rejected &&
                nonCa.reason == OfflineCrlRejection.CERTIFICATE_CONSTRAINTS,
        )
        return listOf(
            "DIFFERENT_CRL_SIGNING_CA_ISSUER_MISMATCH",
            "END_ENTITY_ISSUER_CERTIFICATE_CONSTRAINTS",
        )
    }

    private suspend fun observeMissingNextUpdate(): String {
        val listed =
            assessor.inspectChronology(
                crlDer = listedWithoutNextUpdate,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
            ) as OfflineCrlChronology.Observed
        check(listed.thisUpdate == optionalListIssue && listed.nextUpdate == null)
        check(listed.targetEntryDate == signedEntryTime)
        check(!listed.hasEntriesAfterThisUpdate)
        val empty =
            assessor.inspectChronology(
                crlDer = emptyWithoutNextUpdate,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
            ) as OfflineCrlChronology.Observed
        check(empty.thisUpdate == optionalListIssue && empty.nextUpdate == null)
        check(empty.targetEntryDate == null)
        return "MISSING_NEXT_UPDATE_DISTINGUISHES_LISTED_AND_UNLISTED"
    }

    private suspend fun assess(
        list: ByteArray,
        at: Instant,
        selectedIssuer: ByteArray = issuer,
    ): OfflineCrlResult =
        assessor.assess(
            crlDer = list,
            targetCertificateDer = target,
            issuerCertificateDer = selectedIssuer,
            evaluationTime = at,
        )

    private fun checkStale(result: OfflineCrlResult, issued: Instant, expires: Instant) {
        check(
            result is OfflineCrlResult.Unavailable &&
                result.reason == OfflineCrlUnavailableReason.STALE_LIST,
        )
        check(result.evaluationTime == expires)
        check(result.thisUpdate == issued && result.nextUpdate == expires)
    }
}
