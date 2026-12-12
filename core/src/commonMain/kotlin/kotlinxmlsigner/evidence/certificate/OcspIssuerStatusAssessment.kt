package kotlinxmlsigner.evidence.certificate

import kotlin.time.Duration
import kotlin.time.Instant
import kotlinxmlsigner.internal.certificate.CertificateValidity

internal data class OcspTimingPolicy(val evaluationTime: Instant, val maximumAge: Duration) {
    init {
        require(maximumAge.isFinite() && maximumAge >= Duration.ZERO) {
            "The OCSP maximum age must be finite and nonnegative."
        }
    }
}

internal enum class OcspTemporalRejection {
    FUTURE_EVIDENCE,
    INCONSISTENT_TIMELINE,
    STALE_EVIDENCE,
    ISSUER_OUTSIDE_VALIDITY,
}

/** Exact comparison with the supplied evaluation instant after authentication. */
internal object OcspIssuerStatusAssessment {
    fun evaluate(
        data: OcspStatusData,
        issuerValidity: CertificateValidity,
        policy: OcspTimingPolicy,
    ): OcspTemporalRejection? {
        val at = policy.evaluationTime
        return when {
            data.producedAt > at || data.thisUpdate > at -> OcspTemporalRejection.FUTURE_EVIDENCE
            !hasConsistentTimeline(data) -> OcspTemporalRejection.INCONSISTENT_TIMELINE
            isStale(data, policy) -> OcspTemporalRejection.STALE_EVIDENCE
            !issuerValidity.includes(data.producedAt) || !issuerValidity.includes(at) ->
                OcspTemporalRejection.ISSUER_OUTSIDE_VALIDITY
            else -> null
        }
    }

    private fun hasConsistentTimeline(data: OcspStatusData): Boolean {
        val next = data.nextUpdate
        val revoked = data.revocation
        val hasOrderedWindow = next == null || (next > data.thisUpdate && next >= data.producedAt)
        val hasOrderedRevocation = revoked == null || revoked.time <= data.thisUpdate
        return data.producedAt >= data.thisUpdate && hasOrderedWindow && hasOrderedRevocation
    }

    private fun isStale(data: OcspStatusData, policy: OcspTimingPolicy): Boolean {
        val at = policy.evaluationTime
        val next = data.nextUpdate
        return (next != null && next <= at) || at - data.thisUpdate > policy.maximumAge
    }

    private fun CertificateValidity.includes(instant: Instant): Boolean =
        instant >= notBefore && instant <= notAfter
}
