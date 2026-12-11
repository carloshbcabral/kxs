package kotlinxmlsigner.evidence.certificate

import java.security.cert.CRLReason
import kotlin.time.Instant

/** Reasons an authenticated CRL cannot supply an applicable status. */
public enum class OfflineCrlUnavailableReason {
    /** The signed list does not identify when replacement evidence is due. */
    MISSING_NEXT_UPDATE,
    /** The signed list was issued after the evaluation instant. */
    FUTURE_LIST,
    /** The evaluation instant is at or beyond the signed nextUpdate. */
    STALE_LIST,
    /** The signed update interval or one of the entry dates is inconsistent. */
    INCONSISTENT_TIMELINE,
    /** The issuer certificate did not cover both the list issue time and evaluation time. */
    SIGNER_OUTSIDE_VALIDITY,
}

/** Reasons the supplied CRL or certificate material failed assessment. */
public enum class OfflineCrlRejection {
    /** The supplied bytes or decoded evidence exceed this profile's bounds. */
    INPUT_LIMIT,
    /** The supplied DER or provider interpretation does not conform to this profile. */
    INVALID_EVIDENCE,
    /** The CRL or target does not name the selected issuer. */
    ISSUER_MISMATCH,
    /** A supplied certificate fails the required CA or key-usage constraints. */
    CERTIFICATE_CONSTRAINTS,
    /** The CRL or target certificate signature did not verify under the selected issuer. */
    INVALID_SIGNATURE,
    /** A signing algorithm or key is outside the supported profile. */
    UNSUPPORTED_ALGORITHM,
    /** The list uses a scope or extension that requires a different assessor. */
    UNSUPPORTED_PROFILE,
}

/** Outcome of assessing a single complete direct CRL under an explicitly selected issuer. */
public sealed interface OfflineCrlResult {
    /** An authenticated applicable CRL lists the target certificate. */
    // The library constructs assessment outcomes after processing evidence.
    @Suppress("detekt.UseDataClass")
    public class Revoked
    internal constructor(
        /** The caller's exact evaluation instant. */
        public val evaluationTime: Instant,
        /** Signed issue time of the CRL. */
        public val thisUpdate: Instant,
        /** Exclusive end of the authenticated list's applicability window. */
        public val nextUpdate: Instant,
        /** Revocation date in the signed list entry. */
        public val revocationTime: Instant,
        /** The signed entry reason as reported by the Android X.509 provider, when available. */
        public val revocationReason: CRLReason?,
    ) : OfflineCrlResult

    /**
     * An authenticated applicable CRL does not list the target certificate. This observation
     * describes that one CRL at the evaluation instant.
     */
    // The library constructs assessment outcomes after processing evidence.
    @Suppress("detekt.UseDataClass")
    public class NotListed
    internal constructor(
        /** The caller's exact evaluation instant. */
        public val evaluationTime: Instant,
        /** Signed issue time of the CRL. */
        public val thisUpdate: Instant,
        /** Exclusive end of the authenticated list's applicability window. */
        public val nextUpdate: Instant,
    ) : OfflineCrlResult

    /** An authenticated CRL cannot supply applicable certificate status at this instant. */
    // The library constructs assessment outcomes after processing evidence.
    @Suppress("detekt.UseDataClass")
    public class Unavailable
    internal constructor(
        /** Why the supplied list is unavailable for this assessment. */
        public val reason: OfflineCrlUnavailableReason,
        /** The caller's exact evaluation instant. */
        public val evaluationTime: Instant,
        /** Signed issue time of the CRL. */
        public val thisUpdate: Instant,
        /** Signed nextUpdate when present. */
        public val nextUpdate: Instant?,
    ) : OfflineCrlResult

    /** The supplied evidence failed the bounded direct CRL profile. */
    // The library constructs assessment outcomes after processing evidence.
    @Suppress("detekt.UseDataClass")
    public class Rejected
    internal constructor(
        /** What prevented admission of the evidence. */
        public val reason: OfflineCrlRejection,
    ) : OfflineCrlResult
}

internal fun DirectCrlObservation.toOfflineResult(evaluationTime: Instant): OfflineCrlResult =
    when (val observed = status) {
        DirectCrlStatus.NotListed ->
            OfflineCrlResult.NotListed(
                evaluationTime = evaluationTime,
                thisUpdate = thisUpdate,
                nextUpdate = checkNotNull(nextUpdate),
            )
        is DirectCrlStatus.Revoked ->
            OfflineCrlResult.Revoked(
                evaluationTime = evaluationTime,
                thisUpdate = thisUpdate,
                nextUpdate = checkNotNull(nextUpdate),
                revocationTime = observed.effectiveAt,
                revocationReason = observed.reason,
            )
        is DirectCrlStatus.Unavailable ->
            OfflineCrlResult.Unavailable(
                reason = observed.reason,
                evaluationTime = evaluationTime,
                thisUpdate = thisUpdate,
                nextUpdate = nextUpdate,
            )
    }
