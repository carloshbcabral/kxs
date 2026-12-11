package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant

/** Exact DER identities of one admitted direct CRL and the certificates used to bind it. */
// A constructed copy must not imply admission of a different source, target, or issuer.
@Suppress("detekt.UseDataClass")
public class OfflineCrlEvidenceIdentity
internal constructor(
    /** SHA-256 of the captured direct list. */
    public val crlSha256: String,
    /** SHA-256 of the exact captured target certificate. */
    public val targetCertificateSha256: String,
    /** SHA-256 of the exact captured issuer certificate. */
    public val issuerCertificateSha256: String,
)

/** Evidence about a signed list, independent of the applicability of status at a given date. */
public sealed interface OfflineCrlChronology {
    /** Signed chronology after the direct-list and target/issuer binding checks. */
    public class Observed
    internal constructor(
        /** The admitted source, target, and issuer identities. */
        public val identity: OfflineCrlEvidenceIdentity,
        private val timeline: DirectCrlTimeline,
    ) : OfflineCrlChronology {
        /** Signed issue time of the list. */
        public val thisUpdate: Instant
            get() = timeline.thisUpdate

        /**
         * Signed next update when present. A non-null value at or before thisUpdate is
         * inconsistent.
         */
        public val nextUpdate: Instant?
            get() = timeline.nextUpdate

        /** Signed revocation date of the target entry, or null when the target was not listed. */
        public val targetEntryDate: Instant?
            get() = timeline.targetEntryDate

        /** Whether any signed entry date is later than the list's issue date. */
        public val hasEntriesAfterThisUpdate: Boolean
            get() = timeline.hasEntriesAfterThisUpdate

        /**
         * Whether the signed issue time lies within the issuer certificate's inclusive validity.
         */
        public val issuedWithinIssuerValidity: Boolean
            get() = timeline.issuedWithinIssuerValidity
    }

    /** An input or the bounded direct-list contract prevented admission. */
    // Retain library-owned construction for results issued by the assessor.
    @Suppress("detekt.UseDataClass")
    public class Rejected
    internal constructor(
        /** The stage that prevented bounded admission. */
        public val reason: OfflineCrlRejection,
    ) : OfflineCrlChronology
}
