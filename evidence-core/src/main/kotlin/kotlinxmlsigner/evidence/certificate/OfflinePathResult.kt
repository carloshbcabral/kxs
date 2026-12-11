package kotlinxmlsigner.evidence.certificate

import java.util.Collections
import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedEmbeddedTimestamp

/** Outcomes of the explicit offline certificate-path profile, not overall evidence trust. */
public enum class OfflinePathStatus {
    /** The supplied path passed the bounded offline check at the caller date. */
    PATH_ACCEPTED,
    /** The caller supplied no explicit trust anchors. */
    NO_ANCHORS,
    /** The caller supplied an empty certificate path. */
    EMPTY_PATH,
    /** The supplied material exceeds the bounded certificate-path profile. */
    INPUT_LIMIT,
    /** A certificate failed native parsing or strict representation checks. */
    INVALID_CERTIFICATE,
    /** The first path certificate differs from the authenticated signer certificate. */
    LEAF_MISMATCH,
    /** The authenticated signer certificate was also supplied as an anchor. */
    LEAF_AS_ANCHOR,
    /** An explicit anchor was included in the path that must exclude anchors. */
    ANCHOR_IN_PATH,
    /** The ordered path contains duplicate certificate bytes. */
    DUPLICATE_PATH_CERTIFICATE,
    /** The explicit anchor set contains duplicate certificate bytes. */
    DUPLICATE_ANCHOR,
    /** Issuer material exists in the supplied set but the path order is invalid. */
    MISORDERED_PATH,
    /** A nonterminal issuer is absent from the supplied material. */
    INCOMPLETE_PATH,
    /** The terminal issuer cannot be resolved from the explicit anchors. */
    UNRESOLVED_ISSUER,
    /** The platform validator reported no acceptable explicit trust anchor. */
    UNTRUSTED_ANCHOR,
    /** Certificate constraints, key usage or policies failed validation. */
    INVALID_CONSTRAINTS,
    /** The platform validator rejected a certificate signature. */
    INVALID_SIGNATURE,
    /** A path certificate is not yet valid at the exact caller date. */
    NOT_YET_VALID_AT_CALLER_DATE,
    /** A path certificate has expired at the exact caller date. */
    EXPIRED_AT_CALLER_DATE,
    /** The caller date cannot be represented by the platform validation date. */
    DATE_OUT_OF_RANGE,
    /** A required platform algorithm is unavailable or constrained. */
    UNSUPPORTED_ALGORITHM,
    /** A supplied public key is outside the explicit RSA or named-curve profile. */
    DISALLOWED_KEY,
    /** A supported certificate signature identifier has disallowed parameters. */
    INVALID_ALGORITHM_PARAMETERS,
    /** The platform cannot validate the requested bounded configuration. */
    UNSUPPORTED_CONFIGURATION,
    /** The platform reported revocation despite the offline no-revocation profile. */
    UNEXPECTED_REVOCATION_CHECK,
    /** An expected platform failure prevented a path assessment. */
    EXECUTION_FAILURE,
}

/** Independent evidence axes deliberately remain unassessed. */
public enum class OfflineUnassessed {
    /** This independent evidence axis has not been assessed. */
    NOT_ASSESSED,
}

/** Immutable evidence identity and explicit caller-date path result. */
public class OfflinePathResult
internal constructor(
    /** Bounded offline path status at the explicit caller date. */
    public val path: OfflinePathStatus,
    /** Exact caller-supplied date used for path validity comparisons. */
    public val validationTime: Instant,
    private val binding: AuthenticatedBinding,
    internal val acceptedPathEvidence: AcceptedPathEvidence?,
) {

    /** Revocation remains outside this offline assessment. */
    public val revocation: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED
    /** The authenticated timestamp generation time is not validated as trusted time. */
    public val time: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED
    /** This path result alone never grants trusted-evidence status. */
    public val isTrustedEvidence: Boolean = false
    /** This path result alone never grants XAdES timestamp eligibility. */
    public val isXadesTimestampEligible: Boolean = false

    /** Original authenticated response, with its original native generation-time assertion. */
    public val responseDer: ByteArray
        get() = binding.response.copyOf()

    /** Detached bytes of the original authenticated signer certificate. */
    public val signerCertificateDer: ByteArray
        get() = binding.signer.copyOf()

    /** This projection must never be used as the exact generation-time assertion. */
    public val generationTimeProjection: Instant
        get() = binding.generationProjection

    /** Exact native-decoded fraction, including digits beyond nanoseconds; never reparsed here. */
    public val generationTimeFraction: String?
        get() = binding.generationFraction

    /**
     * Explicit caller anchor selected by PKIX, not an embedded certificate promoted to an anchor.
     */
    public val acceptedAnchorDer: ByteArray?
        get() = acceptedPathEvidence?.copyAnchor()
}

// Preserve captured byte-array identity without generated shallow copy/component/equality methods.
// Revisit only after every array is replaced by a qualified immutable evidence value type.
@Suppress("detekt.UseDataClass")
internal class AuthenticatedBinding(
    val response: ByteArray,
    val signer: ByteArray,
    val generationProjection: Instant,
    val generationFraction: String?,
)

internal class PathRejection(val status: OfflinePathStatus) : RuntimeException()

internal fun rejectPath(status: OfflinePathStatus): Nothing = throw PathRejection(status)

/** An explicit caller-date path assessment linked to the authenticated embedded timestamp. */
public class EmbeddedTimestampPathAssessment
internal constructor(
    /** Original authenticated token, signer and generation-time assertion. */
    public val authenticated: AuthenticatedEmbeddedTimestamp,
    /** Exact validation instant provided by the caller. */
    public val validationTime: Instant,
    /** Bounded offline path outcome at [validationTime]. */
    public val status: OfflinePathStatus,
    internal val acceptedPathEvidence: AcceptedPathEvidence?,
) {
    /** Independent revocation assessment remains pending for this operation. */
    public val revocation: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED

    /** Trusted generation-time assessment remains pending for this operation. */
    public val time: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED

    /** Selected explicit anchor when the path was accepted, returned as a detached copy. */
    public val acceptedAnchorDer: ByteArray?
        get() = acceptedPathEvidence?.copyAnchor()
}

/**
 * One optional OCSP response and one optional CRL for a certificate in the accepted path.
 *
 * The arrays are borrowed until assessment captures its bounded inputs. Keep their bytes stable
 * while the call begins. The path index is zero-based and does not include the trust anchor.
 */
// Generated copy and component methods would expose borrowed array references.
@Suppress("detekt.UseDataClass")
public class TimestampCertificateStatusSources(
    /** Exact position in the accepted leaf-first certificate path. */
    public val pathIndex: Int,
    internal val ocspResponseDer: ByteArray? = null,
    internal val crlDer: ByteArray? = null,
)

/** Ordered revocation observations at the assessment time of the original accepted path. */
// Generated copy and component methods would expose internal path-bound observations.
@Suppress("detekt.UseDataClass")
public class EmbeddedTimestampRevocationAssessment
internal constructor(internal val observations: TimestampPathRevocationObservations) {
    /** Original accepted or rejected explicit path assessment. */
    public val pathAssessment: EmbeddedTimestampPathAssessment = observations.assessment

    /** Whether the path was accepted and could be used to evaluate supplied evidence. */
    public val isAssessed: Boolean = observations is TimestampPathRevocationObservations.Assessed

    /** One entry per non-anchor certificate in path order after path acceptance. */
    public val certificates: List<EmbeddedTimestampCertificateRevocation> =
        when (observations) {
            is TimestampPathRevocationObservations.Assessed ->
                Collections.unmodifiableList(
                    observations.certificates.map { entry ->
                        EmbeddedTimestampCertificateRevocation(
                            path = checkNotNull(pathAssessment.acceptedPathEvidence),
                            evidence = entry,
                        )
                    },
                )
            is TimestampPathRevocationObservations.NotAssessed -> emptyList()
        }
}

/** Independent OCSP and CRL evidence for one bound certificate and issuer. */
public class EmbeddedTimestampCertificateRevocation
internal constructor(
    private val path: AcceptedPathEvidence,
    private val evidence: TimestampCertificateStatusObservations,
) {
    /** Zero-based position in the accepted certificate path. */
    public val pathIndex: Int
        get() = evidence.pathIndex

    /** Exact evaluated certificate DER, returned as a detached copy. */
    public val certificateDer: ByteArray
        get() = path.copyCertificate(pathIndex)

    /** Exact issuer DER selected by the accepted path, returned as a detached copy. */
    public val issuerCertificateDer: ByteArray
        get() = path.copyIssuer(pathIndex)

    /** Supplied OCSP observation, absent when this source was not provided. */
    public val ocsp: OfflineOcspResult?
        get() = evidence.ocsp?.status

    /** Supplied CRL observation, absent when this source was not provided. */
    public val crl: OfflineCrlResult?
        get() = evidence.crl?.status

    /** SHA-256 of captured OCSP bytes, if a source was captured within bounds. */
    public val ocspSourceSha256: String?
        get() = evidence.ocsp?.sourceSha256

    /** SHA-256 of captured CRL bytes, if a source was captured within bounds. */
    public val crlSourceSha256: String?
        get() = evidence.crl?.sourceSha256
}

/** Accepted source types required for one certificate by the caller's policy. */
public enum class RequiredRevocationSources {
    /** Applicable positive OCSP or CRL evidence. */
    EITHER,
    /** Applicable positive OCSP evidence. */
    OCSP,
    /** Applicable positive CRL evidence. */
    CRL,
    /** Applicable positive evidence from both source types. */
    BOTH,
}

/** The result of one explicit certificate status requirement at the assessment instant. */
public enum class CertificateStatusRequirementResult {
    /** The supplied observations satisfy the selected source requirement. */
    SATISFIED,
    /** The observations do not supply the applicable evidence required by the rule. */
    INSUFFICIENT,
    /** An authenticated applicable source reports revocation. */
    REVOKED,
}

/** Order of the original authenticated generation-time assertion and the assessment time. */
public enum class TimestampClaimRelation {
    /** The assertion precedes the assessment time. */
    BEFORE,
    /** The exact assertion equals the assessment time. */
    AT,
    /** The assertion follows the assessment time. */
    AFTER,
}

/** Evaluated source requirements retaining the assessment and its original observations. */
public class EmbeddedTimestampRequirementsResult
internal constructor(
    /** Original ordered, path-bound revocation observations. */
    public val assessment: EmbeddedTimestampRevocationAssessment,
    result: TimestampPathRequirementsResult,
) {
    /** Exact generation-time order, independent of the status requirements. */
    public val claimRelationToAssessment: TimestampClaimRelation = result.claimRelationToAssessment

    /** Per-certificate outcomes in path order, empty when the path was unassessed. */
    public val certificates: List<CertificateStatusRequirementResult> = result.certificates
}
