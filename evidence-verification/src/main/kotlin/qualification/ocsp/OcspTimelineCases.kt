package qualification.ocsp

import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.CertificateValidity
import kotlinxmlsigner.evidence.certificate.OcspCertificateStatus
import kotlinxmlsigner.evidence.certificate.OcspIssuerStatusAssessment
import kotlinxmlsigner.evidence.certificate.OcspRevocation
import kotlinxmlsigner.evidence.certificate.OcspStatusData
import kotlinxmlsigner.evidence.certificate.OcspTemporalRejection
import kotlinxmlsigner.evidence.certificate.OcspTimingPolicy

internal fun verifyOcspTimeline(observed: (String, () -> Unit) -> Unit): Unit =
    OcspTimelineCases(observed).verify()

private class OcspTimelineCases(private val observed: (String, () -> Unit) -> Unit) {
    private val evaluation = Instant.parse("2026-11-29T12:00:00Z")
    private val issue = evaluation - 2.minutes
    private val expires = evaluation + 5.minutes
    private val issuer =
        CertificateValidity(notBefore = evaluation - 10.minutes, notAfter = evaluation + 10.minutes)
    private val status =
        OcspStatusData(
            status = OcspCertificateStatus.GOOD,
            producedAt = issue + 1.minutes,
            thisUpdate = issue,
            nextUpdate = expires,
            revocation = null,
        )

    fun verify() {
        checkOrdering()
        checkIssuerAndAge()
        checkPolicyInputs()
    }

    private fun checkOrdering() {
        expect(
            "Q01-future-produced-at",
            status.copy(producedAt = evaluation + 1.nanoseconds),
            OcspTemporalRejection.FUTURE_EVIDENCE,
        )
        expect(
            "Q02-future-this-update",
            status.copy(thisUpdate = evaluation + 1.nanoseconds),
            OcspTemporalRejection.FUTURE_EVIDENCE,
        )
        expect(
            "Q03-production-before-this-update",
            status.copy(producedAt = issue - 1.nanoseconds),
            OcspTemporalRejection.INCONSISTENT_TIMELINE,
        )
        expect(
            "Q04-window-ends-at-this-update",
            status.copy(nextUpdate = issue),
            OcspTemporalRejection.INCONSISTENT_TIMELINE,
        )
        expect(
            "Q05-window-ends-before-production",
            status.copy(nextUpdate = status.producedAt - 1.nanoseconds),
            OcspTemporalRejection.INCONSISTENT_TIMELINE,
        )
        val recordedRevocation =
            status.copy(
                status = OcspCertificateStatus.REVOKED,
                revocation = OcspRevocation(time = issue, reasonCode = null),
            )
        expect("Q06-revocation-at-this-update", recordedRevocation, null)
        expect(
            "Q07-revocation-after-this-update",
            recordedRevocation.copy(
                revocation = OcspRevocation(time = issue + 1.nanoseconds, reasonCode = null),
            ),
            OcspTemporalRejection.INCONSISTENT_TIMELINE,
        )
    }

    private fun checkIssuerAndAge() {
        expect(
            "Q08-stale-at-next-update",
            status.copy(nextUpdate = evaluation),
            OcspTemporalRejection.STALE_EVIDENCE,
        )
        expect(
            id = "Q09-production-before-issuer-validity",
            data = status,
            expected = OcspTemporalRejection.ISSUER_OUTSIDE_VALIDITY,
            validity = issuer.copy(notBefore = status.producedAt + 1.nanoseconds),
        )
        expect(
            id = "Q10-evaluation-after-issuer-validity",
            data = status,
            expected = OcspTemporalRejection.ISSUER_OUTSIDE_VALIDITY,
            validity = issuer.copy(notAfter = evaluation - 1.nanoseconds),
        )
        expect(
            id = "Q11-inclusive-issuer-validity",
            data = status,
            expected = null,
            validity = CertificateValidity(notBefore = status.producedAt, notAfter = evaluation),
        )
        val withoutNext = status.copy(nextUpdate = null)
        expect(id = "Q12-exact-maximum-age", data = withoutNext, expected = null, age = 2.minutes)
        expect(
            id = "Q13-beyond-maximum-age",
            data = withoutNext,
            expected = OcspTemporalRejection.STALE_EVIDENCE,
            age = 2.minutes - 1.nanoseconds,
        )
    }

    private fun checkPolicyInputs() {
        observed("Q14-negative-maximum-age") {
            check(
                runCatching { OcspTimingPolicy(evaluation, -1.nanoseconds) }.exceptionOrNull()
                    is IllegalArgumentException,
            )
        }
        observed("Q15-infinite-maximum-age") {
            check(
                runCatching { OcspTimingPolicy(evaluation, Duration.INFINITE) }.exceptionOrNull()
                    is IllegalArgumentException,
            )
        }
    }

    private fun expect(
        id: String,
        data: OcspStatusData,
        expected: OcspTemporalRejection?,
        validity: CertificateValidity = issuer,
        age: Duration = 10.minutes,
    ) {
        observed(id) {
            val actual =
                OcspIssuerStatusAssessment.evaluate(
                    data,
                    validity,
                    OcspTimingPolicy(evaluation, age),
                )
            check(actual == expected) {
                "${id} expected ${expected?.name ?: "applicable"}, observed ${actual?.name ?: "applicable"}"
            }
        }
    }
}
