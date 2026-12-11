package kotlinxmlsigner.verification.certificate

import kotlin.time.Duration.Companion.days
import kotlinxmlsigner.evidence.certificate.CertificateStatusRequirementResult
import kotlinxmlsigner.evidence.certificate.EmbeddedTimestampPathAssessment
import kotlinxmlsigner.evidence.certificate.EmbeddedTimestampRevocationAssessment
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineOcspResult
import kotlinxmlsigner.evidence.certificate.OfflineOcspStatus
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.OfflineTimestampPathAssessor
import kotlinxmlsigner.evidence.certificate.RequiredRevocationSources
import kotlinxmlsigner.evidence.certificate.TimestampCertificateStatusSources
import kotlinxmlsigner.evidence.certificate.TimestampClaimRelation

private const val PATH_CERTIFICATE_COUNT = 2
private val eitherPerCertificate = List(PATH_CERTIFICATE_COUNT) { RequiredRevocationSources.EITHER }

internal suspend fun observeRequirementAlternatives(
    assessor: OfflineTimestampPathAssessor,
    path: EmbeddedTimestampPathAssessment,
    earlierPath: EmbeddedTimestampPathAssessment,
    targetOcsp: TimestampCertificateStatusSources,
    issuerCrl: TimestampCertificateStatusSources,
): List<String> {
    val present = assessor.observeSources(path, listOf(targetOcsp, issuerCrl))
    val absent = assessor.observeSources(path, emptyList())
    val earlier = assessor.observeSources(earlierPath, emptyList())
    return observeEither(assessor, present, absent) +
        observeRequirementCount(assessor, present) +
        observeEarlierAssessment(assessor, earlier) +
        observeSourceArguments(
            assessor = assessor,
            path = path,
            target = targetOcsp,
            issuer = issuerCrl,
        )
}

private fun observeEither(
    assessor: OfflineTimestampPathAssessor,
    present: EmbeddedTimestampRevocationAssessment,
    absent: EmbeddedTimestampRevocationAssessment,
): List<String> {
    val evaluation = assessor.evaluateEmbeddedRequirements(present, eitherPerCertificate)
    val (target, issuer) = present.certificates
    check((target.ocsp as? OfflineOcspResult.Applicable)?.status == OfflineOcspStatus.GOOD)
    check(
        target.crl == null &&
            evaluation.certificates.first() == CertificateStatusRequirementResult.SATISFIED,
    )
    check(issuer.ocsp == null && issuer.crl is OfflineCrlResult.NotListed)
    check(evaluation.certificates.last() == CertificateStatusRequirementResult.SATISFIED)

    val unavailable = assessor.evaluateEmbeddedRequirements(absent, eitherPerCertificate)
    check(absent.isAssessed && absent.certificates.all { it.ocsp == null && it.crl == null })
    check(
        unavailable.certificates ==
            List(PATH_CERTIFICATE_COUNT) { CertificateStatusRequirementResult.INSUFFICIENT },
    )
    return listOf(
        "PUBLIC_EITHER_SATISFIED_WITH_OCSP_ONLY",
        "PUBLIC_EITHER_SATISFIED_WITH_CRL_ONLY",
        "PUBLIC_EITHER_INSUFFICIENT_WITHOUT_EVIDENCE",
    )
}

private fun observeRequirementCount(
    assessor: OfflineTimestampPathAssessor,
    assessment: EmbeddedTimestampRevocationAssessment,
): String {
    expectArgumentFailure("Expected one revocation source requirement per path certificate.") {
        assessor.evaluateEmbeddedRequirements(assessment, listOf(RequiredRevocationSources.EITHER))
    }
    return "PUBLIC_REQUIREMENTS_REJECT_WRONG_COUNT"
}

private fun observeEarlierAssessment(
    assessor: OfflineTimestampPathAssessor,
    earlier: EmbeddedTimestampRevocationAssessment,
): String {
    val evaluated = assessor.evaluateEmbeddedRequirements(earlier, eitherPerCertificate)
    check(earlier.pathAssessment.status == OfflinePathStatus.NOT_YET_VALID_AT_CALLER_DATE)
    check(!earlier.isAssessed && evaluated.assessment === earlier)
    check(evaluated.certificates.isEmpty())
    check(evaluated.claimRelationToAssessment == TimestampClaimRelation.AFTER)
    return "PUBLIC_REQUIREMENTS_REPORT_CLAIM_AFTER_ASSESSMENT"
}

private suspend fun observeSourceArguments(
    assessor: OfflineTimestampPathAssessor,
    path: EmbeddedTimestampPathAssessment,
    target: TimestampCertificateStatusSources,
    issuer: TimestampCertificateStatusSources,
): List<String> {
    val outsidePath = TimestampCertificateStatusSources(pathIndex = PATH_CERTIFICATE_COUNT)
    expectArgumentFailure("Repeated TSA certificate status entry.") {
        assessor.observeSources(path, listOf(target, target))
    }
    expectArgumentFailure("Expected a TSA path certificate index.") {
        assessor.observeSources(path, listOf(outsidePath))
    }
    expectArgumentFailure("Too many TSA certificate status entries.") {
        assessor.observeSources(path, listOf(target, issuer, outsidePath))
    }
    return listOf(
        "PUBLIC_REVOCATION_REJECTS_DUPLICATE_POSITION",
        "PUBLIC_REVOCATION_REJECTS_OUT_OF_RANGE_POSITION",
        "PUBLIC_REVOCATION_REJECTS_TOO_MANY_SOURCE_ENTRIES",
    )
}

private suspend fun OfflineTimestampPathAssessor.observeSources(
    path: EmbeddedTimestampPathAssessment,
    sources: List<TimestampCertificateStatusSources>,
): EmbeddedTimestampRevocationAssessment =
    assessEmbeddedRevocation(assessment = path, sources = sources, maximumOcspAge = 1.days)

private inline fun expectArgumentFailure(expectedMessage: String, operation: () -> Unit) {
    val failure = runCatching(operation).exceptionOrNull()
    check(failure is IllegalArgumentException && failure.message == expectedMessage) {
        "Expected the documented argument rejection: $expectedMessage"
    }
}
