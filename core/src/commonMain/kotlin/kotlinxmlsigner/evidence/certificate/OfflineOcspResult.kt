package kotlinxmlsigner.evidence.certificate

import kotlin.time.Duration
import kotlin.time.Instant

/** Caller-selected evaluation instant and maximum age of a signed status. */
internal data class OfflineOcspPolicy(
    /** The exact instant used to evaluate this response. */
    val evaluationTime: Instant,
    /** Maximum elapsed time since the signed thisUpdate value. */
    val maximumAge: Duration,
) {
    init {
        require(maximumAge.isFinite() && maximumAge >= Duration.ZERO)
    }

    fun toTimingPolicy(): OcspTimingPolicy = OcspTimingPolicy(evaluationTime, maximumAge)
}

/** The status carried by applicable, authenticated OCSP evidence. */
internal enum class OfflineOcspStatus {
    /** The responder reports good status for the identified certificate. */
    GOOD,
    /** The responder reports a revocation and its effective time. */
    REVOKED,
    /** The responder reports that it has no known certificate status. */
    UNKNOWN,
}

/** Reasons that no authenticated certificate status is available. */
internal enum class OfflineOcspUnavailableReason {
    /** The responder reports a malformed request. */
    MALFORMED_REQUEST,
    /** The responder reports an internal processing error. */
    INTERNAL_ERROR,
    /** The responder asks the requester to try later. */
    TRY_LATER,
    /** The responder requires a signed request. */
    SIGNATURE_REQUIRED,
    /** The responder reports that the request is unauthorized. */
    UNAUTHORIZED,
    /** The delegate requires separate evidence of its revocation status. */
    RESPONDER_REVOCATION_REQUIRED,
}

/** Stable causes of an unsuccessful offline assessment. */
internal enum class OfflineOcspRejection {
    /** Supplied evidence exceeds a byte or native structure budget. */
    INPUT_LIMIT,
    /** The chosen provider failed independently of the supplied evidence. */
    PROVIDER_FAILURE,
    /** Evidence does not conform to the supported wire and certificate profile. */
    INVALID_EVIDENCE,
    /** The key or algorithm is outside the supported profile. */
    UNSUPPORTED_ALGORITHM,
    /** The signed certificate identifier differs from the supplied certificate pair. */
    CERTIFICATE_ID_MISMATCH,
    /** The supplied issuer relationship failed. */
    ISSUER_MISMATCH,
    /** No signer certificate matches the signed responder identifier. */
    RESPONDER_MISMATCH,
    /** More than one embedded signer matches the signed responder identifier. */
    AMBIGUOUS_RESPONDER,
    /** The response signature did not verify. */
    INVALID_SIGNATURE,
    /** The delegate fails the direct issuance or OCSP signing policy. */
    RESPONDER_UNAUTHORIZED,
    /** A signed time assertion is later than the evaluation instant. */
    FUTURE_EVIDENCE,
    /** The signed time assertions are inconsistent. */
    INCONSISTENT_TIMELINE,
    /** The evidence crossed its freshness limit. */
    STALE_EVIDENCE,
    /** A required signer certificate is outside its validity interval. */
    SIGNER_OUTSIDE_VALIDITY,
}

/** An applicable signed status, unavailable evidence, or a rejected response. */
internal sealed interface OfflineOcspResult {
    /** The status applies at the caller's evaluation time under the selected issuer. */
    class Applicable(
        /** The authenticated certificate status. */
        val status: OfflineOcspStatus,
        /** The exact instant used to evaluate the response. */
        val evaluationTime: Instant,
        private val data: OcspStatusData,
    ) : OfflineOcspResult {
        /** The time at which the responder asserts it produced the response. */
        val producedAt: Instant
            get() = data.producedAt

        /** The time at which the responder asserts the certificate status was correct. */
        val thisUpdate: Instant
            get() = data.thisUpdate

        /** The exclusive end of the signed freshness window when supplied. */
        val nextUpdate: Instant?
            get() = data.nextUpdate

        /** The effective revocation time when the responder reports revocation. */
        val revocationTime: Instant?
            get() = data.revocation?.time

        /** The signed CRLReason code when the responder supplied it. */
        val revocationReasonCode: Int?
            get() = data.revocation?.reasonCode
    }

    /** No applicable authenticated status is available. */
    data class Unavailable(
        /** What prevents an authenticated certificate status from being available. */
        val reason: OfflineOcspUnavailableReason,
    ) : OfflineOcspResult

    /** The response failed the supported profile or the caller's policy. */
    data class Rejected(
        /** What prevented the response from being admitted. */
        val reason: OfflineOcspRejection,
    ) : OfflineOcspResult
}
