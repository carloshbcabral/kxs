package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedEmbeddedTimestamp
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedTimestampResponse
import kotlinxmlsigner.internal.collections.snapshotList

/** Immutable evidence identity and explicit caller-date path result. */
internal class OfflinePathResult(
    /** Bounded offline path status at the explicit caller date. */
    val path: OfflinePathStatus,
    /** Exact caller-supplied date used for path validity comparisons. */
    val validationTime: Instant,
    private val authenticated: AuthenticatedTimestampResponse,
    internal val acceptedPathEvidence: AcceptedPathEvidence?,
) {

    /** Revocation remains outside this offline assessment. */
    val revocation: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED
    /** The authenticated timestamp generation time is not validated as trusted time. */
    val time: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED
    /** This path result alone never grants trusted-evidence status. */
    val isTrustedEvidence: Boolean = false
    /** This path result alone never grants XAdES timestamp eligibility. */
    val isXadesTimestampEligible: Boolean = false

    /** Original authenticated response, with its original native generation-time assertion. */
    val responseDer: ByteArray
        get() = authenticated.responseDer

    /** Detached bytes of the original authenticated signer certificate. */
    val signerCertificateDer: ByteArray
        get() = authenticated.signerCertificateDer

    /** This projection must never be used as the exact generation-time assertion. */
    val generationTimeProjection: Instant
        get() = authenticated.generationTime.instant

    /** Exact authenticated fraction, including digits beyond nanoseconds. */
    val generationTimeFraction: String?
        get() = authenticated.generationTime.fractionalSeconds

    /** Selected explicit caller anchor after successful path assessment. */
    val acceptedAnchorDer: ByteArray?
        get() = acceptedPathEvidence?.copyAnchor()
}

/** An explicit caller-date path assessment linked to the authenticated embedded timestamp. */
internal class EmbeddedTimestampPathAssessment(
    /** Original authenticated token, signer and generation-time assertion. */
    val authenticated: AuthenticatedEmbeddedTimestamp,
    /** Exact validation instant provided by the caller. */
    val validationTime: Instant,
    /** Bounded offline path outcome at [validationTime]. */
    val status: OfflinePathStatus,
    internal val acceptedPathEvidence: AcceptedPathEvidence?,
) {
    /** Independent revocation assessment remains pending for this operation. */
    val revocation: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED

    /** Trusted generation-time assessment remains pending for this operation. */
    val time: OfflineUnassessed = OfflineUnassessed.NOT_ASSESSED

    /** Selected explicit anchor when the path was accepted, returned as a detached copy. */
    val acceptedAnchorDer: ByteArray?
        get() = acceptedPathEvidence?.copyAnchor()
}

/**
 * One optional OCSP response and one optional CRL for a certificate in the accepted path.
 *
 * The arrays are borrowed until assessment captures its bounded inputs. Keep their bytes stable
 * while the call begins. The path index is zero-based and does not include the trust anchor.
 */
internal class TimestampCertificateStatusSources(
    /** Exact position in the accepted leaf-first certificate path. */
    val pathIndex: Int,
    private val ocspResponseDer: ByteArray? = null,
    private val crlDer: ByteArray? = null,
) {
    internal fun capture() =
        CapturedCertificateSources(
            ocsp = captureSource(ocspResponseDer, MAXIMUM_OCSP_RESPONSE_BYTES),
            crl = captureSource(crlDer, DIRECT_CRL_BYTES),
        )
}

/** Ordered revocation observations at the assessment time of the original accepted path. */
internal class EmbeddedTimestampRevocationAssessment(
    private val observations: TimestampPathRevocationObservations,
) {
    /** Original accepted or rejected explicit path assessment. */
    val pathAssessment: EmbeddedTimestampPathAssessment = observations.assessment

    /** Whether the path was accepted and could be used to evaluate supplied evidence. */
    val isAssessed: Boolean = observations is TimestampPathRevocationObservations.Assessed

    /** One entry per non-anchor certificate in path order after path acceptance. */
    val certificates: List<EmbeddedTimestampCertificateRevocation> =
        when (observations) {
            is TimestampPathRevocationObservations.Assessed ->
                snapshotList(
                    observations.certificates.map { entry ->
                        EmbeddedTimestampCertificateRevocation(
                            path = checkNotNull(pathAssessment.acceptedPathEvidence),
                            evidence = entry,
                        )
                    },
                )
            is TimestampPathRevocationObservations.NotAssessed -> emptyList()
        }

    fun evaluate(
        requiredSources: List<RequiredRevocationSources>,
    ): EmbeddedTimestampRequirementsResult =
        EmbeddedTimestampRequirementsResult(
            assessment = this,
            result = TimestampPathRequirements.evaluate(observations, requiredSources),
        )
}

/** Independent OCSP and CRL evidence for one bound certificate and issuer. */
internal class EmbeddedTimestampCertificateRevocation(
    private val path: AcceptedPathEvidence,
    private val evidence: TimestampCertificateStatusObservations,
) {
    /** Zero-based position in the accepted certificate path. */
    val pathIndex: Int
        get() = evidence.pathIndex

    /** Exact evaluated certificate DER, returned as a detached copy. */
    val certificateDer: ByteArray
        get() = path.copyCertificate(pathIndex)

    /** Exact issuer DER selected by the accepted path, returned as a detached copy. */
    val issuerCertificateDer: ByteArray
        get() = path.copyIssuer(pathIndex)

    /** Supplied OCSP observation, absent when this source was not provided. */
    val ocsp: OfflineOcspResult?
        get() = evidence.ocsp?.status

    /** Supplied CRL observation, absent when this source was not provided. */
    val crl: OfflineCrlResult?
        get() = evidence.crl?.status

    /** SHA-256 of captured OCSP bytes, if a source was captured within bounds. */
    val ocspSourceSha256: String?
        get() = evidence.ocsp?.sourceSha256

    /** SHA-256 of captured CRL bytes, if a source was captured within bounds. */
    val crlSourceSha256: String?
        get() = evidence.crl?.sourceSha256
}

/** Accepted source types required for one certificate by the caller's policy. */
internal enum class RequiredRevocationSources {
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
internal enum class CertificateStatusRequirementResult {
    /** The supplied observations satisfy the selected source requirement. */
    SATISFIED,
    /** The observations do not supply the applicable evidence required by the rule. */
    INSUFFICIENT,
    /** An authenticated applicable source reports revocation. */
    REVOKED,
}

/** Order of the original authenticated generation-time assertion and the assessment time. */
internal enum class TimestampClaimRelation {
    /** The assertion precedes the assessment time. */
    BEFORE,
    /** The exact assertion equals the assessment time. */
    AT,
    /** The assertion follows the assessment time. */
    AFTER,
}

/** Evaluated source requirements retaining the assessment and its original observations. */
internal class EmbeddedTimestampRequirementsResult(
    /** Original ordered, path-bound revocation observations. */
    val assessment: EmbeddedTimestampRevocationAssessment,
    result: TimestampPathRequirementsResult,
) {
    /** Exact generation-time order, independent of the status requirements. */
    val claimRelationToAssessment: TimestampClaimRelation = result.claimRelationToAssessment

    /** Per-certificate outcomes in path order, empty when the path was unassessed. */
    val certificates: List<CertificateStatusRequirementResult> = result.certificates
}
