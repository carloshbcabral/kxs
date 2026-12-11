package kotlinxmlsigner.evidence.certificate

import kotlin.time.Duration
import kotlin.time.Instant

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

internal sealed interface OcspIssuerStatusResult {
    data class AuthenticationRejected(val reason: OcspIssuerAuthenticationResult) :
        OcspIssuerStatusResult

    data class TimeRejected(val reason: OcspTemporalRejection) : OcspIssuerStatusResult

    data class Applicable(val data: OcspStatusData) : OcspIssuerStatusResult
}

/** Applies the caller's exact evaluation instant to an issuer-authenticated status. */
internal object OcspIssuerStatusAssessment {
    fun assess(
        response: BasicOcspResponse,
        targetDer: ByteArray,
        issuerDer: ByteArray,
        policy: OcspTimingPolicy,
        checkpoint: () -> Unit,
    ): OcspIssuerStatusResult {
        val authentication =
            OcspIssuerAuthentication.authenticate(
                response = response,
                targetDer = targetDer,
                issuerDer = issuerDer,
                checkpoint = checkpoint,
            )
        if (authentication != OcspIssuerAuthenticationResult.ISSUER_SIGNATURE_MATCHED) {
            return OcspIssuerStatusResult.AuthenticationRejected(authentication)
        }
        val data = OcspStatusDataReader.read(response, checkpoint)
        val issuer =
            NativePathCertificateReader.read(issuerDer, isAnchor = true, checkpoint = checkpoint)
        val rejection = evaluate(data, issuer.validity, policy)
        checkpoint()
        return if (rejection == null) {
            OcspIssuerStatusResult.Applicable(data)
        } else {
            OcspIssuerStatusResult.TimeRejected(rejection)
        }
    }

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
