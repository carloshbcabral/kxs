package kotlinxmlsigner.verification.certificate

import java.security.MessageDigest
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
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
import kotlinxmlsigner.evidence.timestamp.response.AuthenticatedEmbeddedTimestamp
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator

private const val FIRST_PATH_POSITION = 0
private const val LAST_PATH_POSITION = 1
private const val OVERSIZED_OCSP_BYTES = 131_073

internal suspend fun observeEmbeddedRevocation(fixtures: Map<String, ByteArray>): List<String> =
    EmbeddedRevocationCases(fixtures::getValue).observe()

private class EmbeddedRevocationCases(private val load: (String) -> ByteArray) {
    private val tsa = load("TSA.der")
    private val intermediate = load("ISSUER.der")
    private val root = load("ROOT.der")
    private val ocspDer = load("OCSP_GOOD.der")
    private val leafCrl = load("CRL_EMPTY.der")
    private val issuerCrl = load("INTERMEDIATE_CRL_EMPTY.der")
    private val generatedAt = Instant.parse("2026-11-21T13:16:42Z")
    private val later = Instant.parse("2026-11-21T13:16:43Z")
    private val assessor = OfflineTimestampPathAssessor()
    private val maturity = 1.days
    private val leaf =
        TimestampCertificateStatusSources(
            pathIndex = FIRST_PATH_POSITION,
            ocspResponseDer = ocspDer,
            crlDer = leafCrl,
        )
    private val issuer =
        TimestampCertificateStatusSources(pathIndex = LAST_PATH_POSITION, crlDer = issuerCrl)

    suspend fun observe(): List<String> {
        val evidence =
            TimestampResponseAuthenticator()
                .authenticateEmbedded(
                    tokenDer = load("TIMESTAMP_TOKEN.der"),
                    canonicalInput = load("CANONICAL_INPUT.xml"),
                    acceptedPolicies = setOf("1.2.3.4"),
                    signerCertificates = listOf(tsa),
                )
        val certificates = listOf(tsa, intermediate)
        val anchors = listOf(root)
        val assessed =
            assessor.assessEmbedded(
                authenticated = evidence,
                orderedPath = certificates,
                explicitAnchors = anchors,
                validationTime = generatedAt,
            )
        check(assessed.status == OfflinePathStatus.PATH_ACCEPTED)
        val result = observe(assessed, listOf(issuer, leaf))
        val initial = observeAccepted(assessed, result)
        val absent = observeAbsent(assessed)
        val rejected =
            assessor.assessEmbedded(
                authenticated = evidence,
                orderedPath = certificates,
                explicitAnchors = emptyList(),
                validationTime = generatedAt,
            )
        val skipped = observe(rejected, listOf(leaf))
        val unassessed = observeUnassessed(rejected, skipped)
        val dated =
            assessor.assessEmbedded(
                authenticated = evidence,
                orderedPath = certificates,
                explicitAnchors = anchors,
                validationTime = later,
            )
        val laterLeaf =
            TimestampCertificateStatusSources(
                pathIndex = FIRST_PATH_POSITION,
                ocspResponseDer = ocspDer,
                crlDer = load("CRL_REVOKED.der"),
            )
        val laterResult = observe(dated, listOf(laterLeaf, issuer))
        return initial +
            absent +
            unassessed +
            observeOverlapping(laterResult) +
            observeLocalLimit(assessed) +
            observeInvalidAge(assessed) +
            observeRequirements(
                assessor = assessor,
                result = result,
                skipped = skipped,
                laterResult = laterResult,
            ) +
            observeAlternatives(assessed, evidence)
    }

    private suspend fun observeAlternatives(
        assessed: EmbeddedTimestampPathAssessment,
        evidence: AuthenticatedEmbeddedTimestamp,
    ): List<String> =
        observeRequirementAlternatives(
            assessor = assessor,
            path = assessed,
            earlierPath =
                assessor.assessEmbedded(
                    authenticated = evidence,
                    orderedPath = listOf(tsa, intermediate),
                    explicitAnchors = listOf(root),
                    validationTime = generatedAt - 1.seconds,
                ),
            targetOcsp =
                TimestampCertificateStatusSources(FIRST_PATH_POSITION, ocspResponseDer = ocspDer),
            issuerCrl = issuer,
        )

    private suspend fun observe(
        path: EmbeddedTimestampPathAssessment,
        statusSources: List<TimestampCertificateStatusSources>,
    ): EmbeddedTimestampRevocationAssessment =
        assessor.assessEmbeddedRevocation(
            assessment = path,
            sources = statusSources,
            maximumOcspAge = maturity,
        )

    private fun observeAccepted(
        assessed: EmbeddedTimestampPathAssessment,
        result: EmbeddedTimestampRevocationAssessment,
    ): List<String> {
        check(result.isAssessed && result.pathAssessment === assessed)
        check(
            result.certificates.map { it.pathIndex } ==
                listOf(FIRST_PATH_POSITION, LAST_PATH_POSITION),
        )
        val targetStatus = result.certificates[FIRST_PATH_POSITION]
        val issuerStatus = result.certificates[LAST_PATH_POSITION]
        check(targetStatus.certificateDer.contentEquals(tsa))
        check(targetStatus.issuerCertificateDer.contentEquals(intermediate))
        check(issuerStatus.certificateDer.contentEquals(intermediate))
        check(issuerStatus.issuerCertificateDer.contentEquals(root))
        val applicable = checkNotNull(targetStatus.ocsp) as OfflineOcspResult.Applicable
        check(
            applicable.status == OfflineOcspStatus.GOOD && applicable.evaluationTime == generatedAt,
        )
        check(targetStatus.crl is OfflineCrlResult.NotListed)
        check(issuerStatus.crl is OfflineCrlResult.NotListed && issuerStatus.ocsp == null)
        check(targetStatus.ocspSourceSha256 == digest(ocspDer))
        check(targetStatus.crlSourceSha256 == digest(leafCrl))
        check(issuerStatus.crlSourceSha256 == digest(issuerCrl))
        targetStatus.certificateDer.fill(0)
        issuerStatus.issuerCertificateDer.fill(0)
        check(targetStatus.certificateDer.contentEquals(tsa))
        check(issuerStatus.issuerCertificateDer.contentEquals(root))
        return listOf(
            "PUBLIC_REVOCATION_BINDS_ORDERED_CERTIFICATE_AND_ISSUER",
            "PUBLIC_REVOCATION_RETAINS_BOUND_SOURCE_RESULTS",
            "PUBLIC_REVOCATION_CERTIFICATE_COPIES_ARE_DETACHED",
        )
    }

    private suspend fun observeAbsent(assessed: EmbeddedTimestampPathAssessment): String {
        val missing = observe(assessed, listOf(leaf))
        val terminal = missing.certificates[LAST_PATH_POSITION]
        check(missing.isAssessed && terminal.ocsp == null && terminal.crl == null)
        return "PUBLIC_REVOCATION_RETAINS_MISSING_SOURCE"
    }

    private fun observeUnassessed(
        rejected: EmbeddedTimestampPathAssessment,
        skipped: EmbeddedTimestampRevocationAssessment,
    ): String {
        check(
            !skipped.isAssessed &&
                skipped.certificates.isEmpty() &&
                skipped.pathAssessment === rejected,
        )
        return "PUBLIC_REVOCATION_RETAINS_UNASSESSED_PATH"
    }

    private fun observeOverlapping(result: EmbeddedTimestampRevocationAssessment): String {
        val current = result.certificates.first()
        val ocsp = checkNotNull(current.ocsp) as OfflineOcspResult.Applicable
        val crl = checkNotNull(current.crl) as OfflineCrlResult.Revoked
        check(ocsp.status == OfflineOcspStatus.GOOD && crl.revocationTime == later)
        return "PUBLIC_REVOCATION_RETAINS_OVERLAPPING_SIGNED_OBSERVATIONS"
    }

    private suspend fun observeLocalLimit(assessed: EmbeddedTimestampPathAssessment): String {
        val large =
            TimestampCertificateStatusSources(
                pathIndex = FIRST_PATH_POSITION,
                ocspResponseDer = ByteArray(OVERSIZED_OCSP_BYTES),
            )
        val rejected = observe(assessed, listOf(large, issuer))
        check(rejected.certificates.first().ocsp is OfflineOcspResult.Rejected)
        check(rejected.certificates.first().ocspSourceSha256 == null)
        check(rejected.certificates[LAST_PATH_POSITION].crl is OfflineCrlResult.NotListed)
        return "PUBLIC_REVOCATION_SOURCE_LIMIT_IS_LOCAL"
    }

    private suspend fun observeInvalidAge(assessed: EmbeddedTimestampPathAssessment): String {
        try {
            assessor.assessEmbeddedRevocation(
                assessment = assessed,
                sources = emptyList(),
                maximumOcspAge = Duration.INFINITE,
            )
        } catch (_: IllegalArgumentException) {
            return "PUBLIC_REVOCATION_REQUIRES_VALID_AGE"
        }
        error("Nonfinite OCSP age was accepted")
    }
}

private fun observeRequirements(
    assessor: OfflineTimestampPathAssessor,
    result: EmbeddedTimestampRevocationAssessment,
    skipped: EmbeddedTimestampRevocationAssessment,
    laterResult: EmbeddedTimestampRevocationAssessment,
): List<String> {
    val mixed =
        assessor.evaluateEmbeddedRequirements(
            assessment = result,
            requiredSources = listOf(RequiredRevocationSources.BOTH, RequiredRevocationSources.CRL),
        )
    check(mixed.assessment === result)
    check(mixed.claimRelationToAssessment == TimestampClaimRelation.AT)
    check(
        mixed.certificates ==
            listOf(
                CertificateStatusRequirementResult.SATISFIED,
                CertificateStatusRequirementResult.SATISFIED,
            ),
    )
    val both =
        assessor.evaluateEmbeddedRequirements(
            assessment = result,
            requiredSources =
                listOf(RequiredRevocationSources.BOTH, RequiredRevocationSources.BOTH),
        )
    check(
        both.certificates ==
            listOf(
                CertificateStatusRequirementResult.SATISFIED,
                CertificateStatusRequirementResult.INSUFFICIENT,
            ),
    )
    val unassessed = assessor.evaluateEmbeddedRequirements(skipped, emptyList())
    check(unassessed.assessment === skipped && unassessed.certificates.isEmpty())
    for (requirement in RequiredRevocationSources.entries) {
        val evaluation =
            assessor.evaluateEmbeddedRequirements(
                assessment = laterResult,
                requiredSources = listOf(requirement, RequiredRevocationSources.CRL),
            )
        check(evaluation.claimRelationToAssessment == TimestampClaimRelation.BEFORE)
        check(
            evaluation.certificates ==
                listOf(
                    CertificateStatusRequirementResult.REVOKED,
                    CertificateStatusRequirementResult.SATISFIED,
                ),
        )
    }
    return listOf(
        "PUBLIC_MIXED_REQUIREMENTS_ARE_EXPLICIT",
        "PUBLIC_BOTH_SOURCES_RETURNS_MISSING_INTERMEDIATE_OCSP",
        "PUBLIC_REQUIREMENTS_RETAIN_UNASSESSED_PATH",
        "PUBLIC_REQUIREMENTS_RETAIN_APPLICABLE_REVOCATION",
    )
}

private fun digest(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
