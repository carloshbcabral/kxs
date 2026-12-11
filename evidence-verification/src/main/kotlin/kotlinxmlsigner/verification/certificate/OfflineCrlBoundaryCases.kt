package kotlinxmlsigner.verification.certificate

import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflineCrlAssessor
import kotlinxmlsigner.evidence.certificate.OfflineCrlChronology
import kotlinxmlsigner.evidence.certificate.OfflineCrlRejection
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlUnavailableReason

internal class OfflineCrlBoundaryCases(load: (String) -> ByteArray) {
    private val assess = OfflineCrlAssessor()
    private val legacyIssuer = load("ISSUER.der")
    private val legacyTarget = load("LISTED.der")
    private val unrelatedCa = load("OTHER_CA.der")
    private val undatedListed = load("NO_NEXT_UPDATE_LISTED.der")
    private val undatedEmpty = load("NO_NEXT_UPDATE_EMPTY.der")
    private val issuer = load("CRL_BOUNDARY_ISSUER.der")
    private val target = load("CRL_BOUNDARY_TARGET.der")
    private val yearBoundary = load("UTC_TO_GENERALIZED.der")
    private val numbered = load("GENERALIZED_CRL_NUMBER.der")
    private val issuerExpiry = Instant.parse("2050-01-03T00:00:00Z")
    private val nextUpdate = Instant.parse("2050-01-04T00:00:00Z")
    private val numberedIssue = Instant.parse("2050-01-02T00:00:00Z")

    suspend fun observe(): List<String> = observeOptionalWindow() + observeCalendarBoundaries()

    private suspend fun observeOptionalWindow(): List<String> {
        val issue = Instant.parse("2026-11-21T09:15:08Z")
        val unavailable = assessLegacy(list = undatedListed, at = issue)
        check(unavailable is OfflineCrlResult.Unavailable)
        check(unavailable.reason == OfflineCrlUnavailableReason.MISSING_NEXT_UPDATE)
        check(unavailable.evaluationTime == issue && unavailable.thisUpdate == issue)
        check(unavailable.nextUpdate == null)

        val before = issue - 1.nanoseconds
        val future = assessLegacy(list = undatedEmpty, at = before)
        check(future is OfflineCrlResult.Unavailable)
        check(future.reason == OfflineCrlUnavailableReason.FUTURE_LIST)
        check(future.evaluationTime == before && future.thisUpdate == issue)
        check(future.nextUpdate == null)

        val mismatched =
            assess.inspectChronology(
                crlDer = undatedListed,
                targetCertificateDer = legacyTarget,
                issuerCertificateDer = unrelatedCa,
            )
        check(mismatched is OfflineCrlChronology.Rejected)
        check(mismatched.reason == OfflineCrlRejection.ISSUER_MISMATCH)
        return listOf(
            "LISTED_V1_WITHOUT_NEXT_UPDATE_IS_UNAVAILABLE_AT_ISSUE",
            "V1_WITHOUT_NEXT_UPDATE_IS_FUTURE_BEFORE_ISSUE",
            "V1_WITHOUT_NEXT_UPDATE_REJECTS_UNRELATED_ISSUER",
        )
    }

    private suspend fun observeCalendarBoundaries(): List<String> {
        val issue = Instant.parse("2049-12-31T01:00:00Z")
        val calendarChange = Instant.parse("2050-01-01T00:00:00Z")
        val crossed = assessBoundary(list = yearBoundary, at = calendarChange)
        check(crossed is OfflineCrlResult.NotListed)
        check(crossed.thisUpdate == issue && crossed.nextUpdate == nextUpdate)
        check(crossed.evaluationTime == calendarChange)

        val last = assessBoundary(list = numbered, at = issuerExpiry)
        check(last is OfflineCrlResult.NotListed)
        check(last.evaluationTime == issuerExpiry && last.thisUpdate == numberedIssue)
        check(last.nextUpdate == nextUpdate)

        val after = issuerExpiry + 1.nanoseconds
        val outside = assessBoundary(list = numbered, at = after)
        check(outside is OfflineCrlResult.Unavailable)
        check(outside.reason == OfflineCrlUnavailableReason.SIGNER_OUTSIDE_VALIDITY)
        check(outside.evaluationTime == after && outside.thisUpdate == numberedIssue)
        check(outside.nextUpdate == nextUpdate)

        val chronology =
            assess.inspectChronology(
                crlDer = numbered,
                targetCertificateDer = target,
                issuerCertificateDer = issuer,
            )
        check(chronology is OfflineCrlChronology.Observed)
        check(chronology.thisUpdate == numberedIssue && chronology.nextUpdate == nextUpdate)
        check(chronology.targetEntryDate == null && !chronology.hasEntriesAfterThisUpdate)
        check(chronology.issuedWithinIssuerValidity)
        return listOf(
            "V1_DIRECT_CRL_CROSSES_UTC_TIME_BOUNDARY",
            "V2_NUMBERED_LIST_APPLIES_AT_ISSUER_NOT_AFTER",
            "V2_NUMBERED_LIST_IS_UNAVAILABLE_AFTER_ISSUER_NOT_AFTER",
            "V2_NUMBERED_LIST_RETAINS_GENERALIZED_TIME_CHRONOLOGY",
        )
    }

    private suspend fun assessLegacy(list: ByteArray, at: Instant): OfflineCrlResult =
        assess.assess(
            crlDer = list,
            targetCertificateDer = legacyTarget,
            issuerCertificateDer = legacyIssuer,
            evaluationTime = at,
        )

    private suspend fun assessBoundary(list: ByteArray, at: Instant): OfflineCrlResult =
        assess.assess(
            crlDer = list,
            targetCertificateDer = target,
            issuerCertificateDer = issuer,
            evaluationTime = at,
        )
}
