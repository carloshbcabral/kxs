package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.TimestampGenerationTime
import kotlinxmlsigner.internal.collections.snapshotList

internal data class TimestampPathRequirementsResult(
    val observations: TimestampPathRevocationObservations,
    val claimRelationToAssessment: TimestampClaimRelation,
    val certificates: List<CertificateStatusRequirementResult>,
)

/**
 * Evaluates explicitly supplied status requirements, preserving the original signed observations.
 */
internal object TimestampPathRequirements {
    private const val NANOSECOND_DIGITS: Int = 9

    fun evaluate(
        observations: TimestampPathRevocationObservations,
        requiredSources: List<RequiredRevocationSources>,
    ): TimestampPathRequirementsResult {
        val assessment = observations.assessment
        val relation =
            claimRelation(assessment.authenticated.generationTime, assessment.validationTime)
        val certificates =
            if (observations is TimestampPathRevocationObservations.Assessed) {
                require(requiredSources.size == observations.certificates.size) {
                    "Expected one revocation source requirement per path certificate."
                }
                val rules = requiredSources.iterator()
                val results =
                    observations.certificates.map { entry ->
                        require(rules.hasNext()) { "Missing certificate status requirement." }
                        evaluateCertificate(entry, rules.next())
                    }
                require(!rules.hasNext()) { "Unexpected certificate status requirement." }
                results
            } else {
                emptyList()
            }
        return TimestampPathRequirementsResult(
            observations = observations,
            claimRelationToAssessment = relation,
            certificates = snapshotList(certificates),
        )
    }

    fun claimRelation(
        asserted: TimestampGenerationTime,
        assessmentTime: Instant,
    ): TimestampClaimRelation =
        when {
            asserted.instant < assessmentTime -> TimestampClaimRelation.BEFORE
            asserted.instant > assessmentTime -> TimestampClaimRelation.AFTER
            hasSubnanosecond(asserted.fractionalSeconds) -> TimestampClaimRelation.AFTER
            else -> TimestampClaimRelation.AT
        }

    private fun hasSubnanosecond(fraction: String?): Boolean =
        fraction != null && fraction.drop(NANOSECOND_DIGITS).any { it != '0' }

    private fun evaluateCertificate(
        evidence: TimestampCertificateStatusObservations,
        requiredSources: RequiredRevocationSources,
    ): CertificateStatusRequirementResult {
        val ocsp = (evidence.ocsp?.status as? OfflineOcspResult.Applicable)?.status
        val crl = evidence.crl?.status
        return when {
            ocsp == OfflineOcspStatus.REVOKED || crl is OfflineCrlResult.Revoked ->
                CertificateStatusRequirementResult.REVOKED
            satisfies(
                required = requiredSources,
                ocsp = ocsp == OfflineOcspStatus.GOOD,
                crl = crl is OfflineCrlResult.NotListed,
            ) -> CertificateStatusRequirementResult.SATISFIED
            else -> CertificateStatusRequirementResult.INSUFFICIENT
        }
    }

    private fun satisfies(
        required: RequiredRevocationSources,
        ocsp: Boolean,
        crl: Boolean,
    ): Boolean =
        when (required) {
            RequiredRevocationSources.EITHER -> ocsp || crl
            RequiredRevocationSources.OCSP -> ocsp
            RequiredRevocationSources.CRL -> crl
            RequiredRevocationSources.BOTH -> ocsp && crl
        }
}
